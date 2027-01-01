use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use opcua_core::{comms::secure_channel::SecureChannel, trace_read_lock, trace_write_lock};
use opcua_crypto::{random, CertificateStore, SecurityPolicy, X509};
use parking_lot::RwLock;
use tokio::sync::Notify;
use tracing::{debug, error, info};

use crate::{identity_token::IdentityToken, info::ServerInfo};
use opcua_types::{
    ActivateSessionRequest, ActivateSessionResponse, ByteString, CloseSessionRequest,
    CloseSessionResponse, CreateSessionRequest, CreateSessionResponse, Error, NodeId,
    ResponseHeader, SignatureData, StatusCode,
};

use super::{instance::Session, message_handler::MessageHandler};

/// Get the status code of an error caused by what the peer sent.
///
/// Converting an [`Error`] to a [`StatusCode`] logs it at error level. A peer which has not been
/// authenticated yet must not be able to grow the log that way, so this logs at debug level.
pub(super) fn refusal_status(err: Error) -> StatusCode {
    debug!("{err}");
    err.status()
}

/// Get the status code of a failure to authenticate a user. Refused identity tokens are logged
/// at debug level, anything else may be a fault in the authenticator and is logged as an error.
fn authentication_failure_status(err: Error) -> StatusCode {
    match err.status() {
        StatusCode::BadIdentityTokenInvalid
        | StatusCode::BadIdentityTokenRejected
        | StatusCode::BadUserAccessDenied
        | StatusCode::BadUserSignatureInvalid
        | StatusCode::BadCertificateInvalid
        | StatusCode::BadSecurityPolicyRejected
        | StatusCode::BadSecurityChecksFailed => refusal_status(err),
        _ => err.into(),
    }
}

/// Whether two certificates are the same, comparing their DER encoding.
pub(super) fn is_same_certificate(a: &X509, b: &X509) -> bool {
    matches!((a.to_der(), b.to_der()), (Ok(a), Ok(b)) if a == b)
}

static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(1);

pub(super) fn next_session_id() -> (NodeId, u32) {
    // Session id will be a string identifier
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    (NodeId::new(1, session_id), session_id)
}

/// Manages all sessions on the server.
pub struct SessionManager {
    sessions: HashMap<NodeId, Arc<RwLock<Session>>>,
    info: Arc<ServerInfo>,
    notify: Arc<Notify>,
}

impl SessionManager {
    pub(crate) fn new(info: Arc<ServerInfo>, notify: Arc<Notify>) -> Self {
        Self {
            sessions: Default::default(),
            info,
            notify,
        }
    }

    /// Get a session by its authentication token.
    pub fn find_by_token(&self, authentication_token: &NodeId) -> Option<Arc<RwLock<Session>>> {
        Self::find_by_token_int(&self.sessions, authentication_token)
    }

    fn find_by_token_int(
        sessions: &HashMap<NodeId, Arc<RwLock<Session>>>,
        authentication_token: &NodeId,
    ) -> Option<Arc<RwLock<Session>>> {
        sessions
            .iter()
            .find(|(_, s)| &s.read().authentication_token == authentication_token)
            .map(|p| p.1.clone())
    }

    pub(crate) fn create_session(
        &mut self,
        channel: &mut SecureChannel,
        certificate_store: &RwLock<CertificateStore>,
        request: &CreateSessionRequest,
    ) -> Result<CreateSessionResponse, StatusCode> {
        if self.sessions.len() >= self.info.config.limits.max_sessions {
            return Err(StatusCode::BadTooManySessions);
        }

        // TODO: Auditing and diagnostics.
        // TODO request.endpoint_url should match hostname of server application certificate
        if request.endpoint_url.is_empty() {
            debug!("Create session was passed an null endpoint url");
            return Err(StatusCode::BadTcpEndpointUrlInvalid);
        }

        // Find matching end points for this url
        let Some(endpoints) = self
            .info
            .new_endpoint_descriptions(request.endpoint_url.as_ref())
        else {
            return Err(StatusCode::BadTcpEndpointUrlInvalid);
        };

        let security_policy = channel.security_policy();

        if !matches!(security_policy, SecurityPolicy::None)
            && request.client_nonce.len() < self.info.config.session_nonce_length
        {
            debug!("Create session was passed a client nonce that is too short, expected at least {} bytes, got {}", 
                self.info.config.session_nonce_length, request.client_nonce.len()
            );
            return Err(StatusCode::BadNonceInvalid);
        }

        let client_certificate = if security_policy != SecurityPolicy::None {
            let cert =
                X509::from_byte_string(&request.client_certificate).map_err(refusal_status)?;
            Self::verify_channel_certificate(channel, &cert)?;
            let store = trace_read_lock!(certificate_store);
            store
                .validate_or_reject_application_instance_cert(&cert, security_policy, None, None)
                // The certificate store does its own logging of failures.
                .map_err(refusal_status)?;
            Some(cert)
        } else {
            None
        };

        let session_timeout = self
            .info
            .config
            .max_session_timeout_ms
            .min(request.requested_session_timeout.floor() as u64);
        let max_request_message_size = self.info.config.limits.max_message_size as u32;

        let server_signature = if let Some(ref pkey) = self.info.server_pkey {
            opcua_crypto::create_signature_data(
                pkey,
                security_policy,
                &request.client_certificate,
                &request.client_nonce,
            )
            .unwrap_or_else(|err| {
                error!(
                    "Cannot create signature data from private key, check log and error {:?}",
                    err
                );
                SignatureData::null()
            })
        } else {
            SignatureData::null()
        };

        let authentication_token = NodeId::new(0, random::byte_string(32));
        let server_nonce = random::byte_string(self.info.config.session_nonce_length);
        let server_certificate = self.info.server_certificate_as_byte_string();
        let server_endpoints = Some(endpoints);

        let session = Session::create(
            &self.info,
            authentication_token.clone(),
            channel.secure_channel_id(),
            session_timeout,
            max_request_message_size,
            request.max_response_message_size,
            request.endpoint_url.clone(),
            security_policy.to_uri().to_string(),
            IdentityToken::None,
            client_certificate,
            server_nonce.clone(),
            request.session_name.clone(),
            request.client_description.clone(),
            channel.security_mode(),
        );
        info!("Created new session with ID {}", session.session_id());

        let session_id = session.session_id().clone();
        self.sessions
            .insert(session_id.clone(), Arc::new(RwLock::new(session)));

        // Increment metrics.
        self.info
            .diagnostics
            .set_current_session_count(self.sessions.len() as u32);
        self.info.diagnostics.inc_session_count();

        self.notify.notify_waiters();

        Ok(CreateSessionResponse {
            response_header: ResponseHeader::new_good(&request.request_header),
            session_id,
            authentication_token,
            revised_session_timeout: session_timeout as f64,
            server_nonce,
            server_certificate,
            server_endpoints,
            server_software_certificates: None,
            server_signature,
            max_request_message_size,
        })
    }

    /// Check that `certificate`, which is that of a `CreateSession` request or of a session to
    /// activate, is the one the client opened the secure channel with. Certificate chains are
    /// compared by their leading certificate, which is the only one read from either message.
    ///
    /// Nothing is verified on a channel without a security policy, so it never matches, even if
    /// the client sent a certificate when opening it.
    ///
    /// Refusals are logged at debug level only, since the peer has not been authenticated yet
    /// and must not be able to grow the log.
    fn verify_channel_certificate(
        channel: &SecureChannel,
        certificate: &X509,
    ) -> Result<(), StatusCode> {
        let matches = channel.security_policy() != SecurityPolicy::None
            && channel
                .remote_cert()
                .is_some_and(|c| is_same_certificate(&c, certificate));
        if matches {
            Ok(())
        } else {
            debug!("The client certificate of the session is not the one of the secure channel");
            Err(StatusCode::BadSecurityChecksFailed)
        }
    }

    fn verify_client_signature(
        security_policy: SecurityPolicy,
        info: &ServerInfo,
        session: &Session,
        client_signature: &SignatureData,
    ) -> Result<(), Error> {
        if let Some(client_certificate) = session.client_certificate() {
            if let Some(ref server_certificate) = info.server_certificate {
                opcua_crypto::verify_signature_data(
                    client_signature,
                    security_policy,
                    client_certificate,
                    server_certificate,
                    session.session_nonce().as_ref(),
                )?;
                Ok(())
            } else {
                let message =
                    "Client signature verification failed, server has no server certificate";
                // The caller logs at debug level only, but this is a fault in the server.
                error!("{message}");
                Err(Error::new(StatusCode::BadUnexpectedError, message))
            }
        } else {
            Err(Error::new(
                StatusCode::BadUnexpectedError,
                "Client signature verification failed, session has no client certificate",
            ))
        }
    }

    pub(crate) fn expire_session(&mut self, id: &NodeId) {
        let Some(session) = self.sessions.remove(id) else {
            return;
        };
        self.info
            .diagnostics
            .set_current_session_count(self.sessions.len() as u32);
        self.info.diagnostics.inc_session_timeout_count();

        info!("Session {id} has expired, removing it from the session map. Subscriptions will remain until they individually expire");

        let mut session = trace_write_lock!(session);
        session.close();
    }

    pub(crate) fn check_session_expiry(&self) -> (Instant, Vec<NodeId>) {
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut expiry = now + Duration::from_millis(self.info.config.max_session_timeout_ms);
        for (id, session) in &self.sessions {
            let deadline = session.read().deadline();
            if deadline < now {
                expired.push(id.clone());
            } else if deadline < expiry {
                expiry = deadline;
            }
        }

        (expiry, expired)
    }
}

// This is a non-self method to avoid holding the manager
// across an await point.
pub(crate) async fn close_session(
    mgr_lck: &RwLock<SessionManager>,
    channel: &mut SecureChannel,
    handler: &mut MessageHandler,
    request: &CloseSessionRequest,
) -> Result<CloseSessionResponse, StatusCode> {
    let (session, id, token) = {
        let mut mgr = trace_write_lock!(mgr_lck);
        let Some(session) = mgr.find_by_token(&request.request_header.authentication_token) else {
            return Err(StatusCode::BadSessionIdInvalid);
        };
        let (id, token, session_id) = {
            let session = trace_read_lock!(session);
            let id = session.session_id_numeric();
            let token = session.user_token().cloned();

            let secure_channel_id = channel.secure_channel_id();
            if !session.is_activated() && session.secure_channel_id() != secure_channel_id {
                error!("close_session rejected, secure channel id {} for inactive session does not match one used to create session, {}", secure_channel_id, session.secure_channel_id());
                return Err(StatusCode::BadSecureChannelIdInvalid);
            }
            let session_id = session.session_id().clone();
            (id, token, session_id)
        };

        info!("Closed session with ID {}", session_id);
        let session = mgr.sessions.remove(&session_id).unwrap();
        {
            let mut session_lck = trace_write_lock!(session);
            session_lck.close();
        }
        mgr.info
            .diagnostics
            .set_current_session_count(mgr.sessions.len() as u32);
        (session, id, token)
    };

    if request.delete_subscriptions {
        if let Some(token) = token {
            handler
                .delete_session_subscriptions(id, session, token)
                .await;
        }
        // The token might be None if the session was never activated. No need to delete subscriptions in that case.
    }

    Ok(CloseSessionResponse {
        response_header: ResponseHeader::new_good(&request.request_header),
    })
}

/// Whether `session`'s current nonce still matches `expected` -- i.e. whether it's safe to commit
/// an activation that was authenticated against `expected` some time ago (across an `.await`
/// where no lock was held on `session`). See `activate_session`'s own use of this.
fn nonce_still_current(session: &Session, expected: &ByteString) -> bool {
    session.session_nonce() == expected
}

pub(crate) async fn activate_session(
    mgr_lck: &RwLock<SessionManager>,
    channel: &mut SecureChannel,
    request: &ActivateSessionRequest,
    handler: &mut MessageHandler,
) -> Result<ActivateSessionResponse, StatusCode> {
    let security_policy = channel.security_policy();
    let security_mode = channel.security_mode();
    let secure_channel_id = channel.secure_channel_id();
    let server_nonce = security_policy.random_nonce();
    let (endpoint_url, session_nonce, session_lck, info) = {
        let mgr = trace_read_lock!(mgr_lck);
        let Some(session_lck) = mgr.find_by_token(&request.request_header.authentication_token)
        else {
            return Err(StatusCode::BadSessionIdInvalid);
        };

        let (endpoint_url, session_nonce) = {
            let session = trace_read_lock!(session_lck);
            session.validate_timed_out()?;

            // The channel can't change before the session is activated below, since it is
            // borrowed for the duration of this call.
            if let Some(client_certificate) = session.client_certificate() {
                SessionManager::verify_channel_certificate(channel, client_certificate)?;
            }

            let endpoint_url = session.endpoint_url().to_string();

            if !mgr
                .info
                .endpoint_exists(&endpoint_url, security_policy, security_mode)
            {
                debug!("activate_session, Endpoint dues not exist for requested url & mode {}, {:?} / {:?}",
                endpoint_url, security_policy, security_mode);
                return Err(StatusCode::BadTcpEndpointUrlInvalid);
            }

            if security_policy != SecurityPolicy::None {
                SessionManager::verify_client_signature(
                    security_policy,
                    &mgr.info,
                    &session,
                    &request.client_signature,
                )
                .map_err(refusal_status)?;
            }
            (endpoint_url, session.session_nonce().clone())
        };
        (endpoint_url, session_nonce, session_lck, mgr.info.clone())
    };

    let user_token = info
        .authenticate_endpoint(
            request,
            &endpoint_url,
            security_policy,
            security_mode,
            request.user_identity_token.clone(),
            &session_nonce,
        )
        .await
        .map_err(authentication_failure_status)?;

    let (server_nonce, session_id) = {
        let mut session = trace_write_lock!(session_lck);

        if !session.is_activated() && session.secure_channel_id() != secure_channel_id {
            debug!("activate session, rejected secure channel id {} for inactive session does not match one used to create session, {}", secure_channel_id, session.secure_channel_id());
            return Err(StatusCode::BadSecureChannelIdInvalid);
        }
        // TODO additional validation here for user identity token

        // The session nonce was snapshotted above under a read lock, then `authenticate_endpoint`
        // awaited with no lock held. If a second, concurrent ActivateSession for the same session
        // completed in that window, it rotated the nonce (see `Session::activate`'s
        // `server_nonce`/`session_nonce` update) -- committing this activation anyway would let a
        // stale, already-superseded nonce activate, weakening the replay/freshness guarantee the
        // nonce exists to provide. Re-check under the same write lock that commits the activation.
        if !nonce_still_current(&session, &session_nonce) {
            return Err(StatusCode::BadNonceInvalid);
        }

        // TODO: If the user identity changed here, we need to re-check permissions for any created monitored items.
        // It may be possible to just create a "fake" UserAccessLevel for each monitored item and pass it to the auth manager.
        // The standard also mentions that a server may need to
        // "Tear down connections to an underlying system and re-establish them using the new credentials". We need some way to
        // handle this eventuality, perhaps a dedicated node-manager endpoint that can be called here.
        session.activate(
            secure_channel_id,
            server_nonce,
            IdentityToken::new(request.user_identity_token.clone()),
            request.locale_ids.clone(),
            user_token.clone(),
        );
        (
            session.session_nonce().clone(),
            session.session_id_numeric(),
        )
    };

    let namespaces = handler.get_namespaces_for_user(session_lck.clone(), session_id, user_token);
    {
        channel.set_namespaces(namespaces);
    }

    // TODO: Audit

    Ok(ActivateSessionResponse {
        response_header: ResponseHeader::new_good(&request.request_header),
        server_nonce,
        results: None,
        diagnostic_infos: None,
    })
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc};

    use opcua_core::{comms::secure_channel::SecureChannel, sync::RwLock};
    use opcua_crypto::{random, CertificateStore, SecureChannelRole, SecurityPolicy, X509};
    use opcua_types::{ApplicationDescription, MessageSecurityMode, NodeId, StatusCode, UAString};

    use crate::{authenticator::UserToken, identity_token::IdentityToken, ServerBuilder};

    use super::{nonce_still_current, Session, SessionManager};

    #[test]
    fn channel_certificate_only_matches_on_a_secured_channel() {
        let certificate = || {
            X509::cert_and_pkey(&ApplicationDescription::default().into())
                .unwrap()
                .0
        };
        let (own, other) = (certificate(), certificate());
        let mut channel = SecureChannel::new(
            Arc::new(RwLock::new(CertificateStore::new(Path::new(
                "./does-not-exist",
            )))),
            SecureChannelRole::Server,
            Default::default(),
        );
        let verify = |channel: &SecureChannel, certificate: &X509| {
            SessionManager::verify_channel_certificate(channel, certificate)
        };
        let refused = Err(StatusCode::BadSecurityChecksFailed);

        channel.set_security_policy(SecurityPolicy::Basic256Sha256);
        assert_eq!(verify(&channel, &own), refused);
        channel.set_remote_cert(Some(own.clone()));
        assert_eq!(verify(&channel, &own), Ok(()));
        assert_eq!(verify(&channel, &other), refused);

        channel.set_security_policy(SecurityPolicy::None);
        assert_eq!(verify(&channel, &own), refused);
    }

    /// `nonce_still_current` is what `activate_session` re-checks under the write lock that
    /// commits an activation, guarding against a stale nonce (captured before an intervening
    /// `.await`) committing after a concurrent activation has already rotated it. This test
    /// exercises that check directly, in isolation from the concurrency it protects against.
    #[tokio::test]
    async fn nonce_still_current_detects_rotation() {
        let (_server, handle) = ServerBuilder::new_anonymous("nonce check test")
            .without_node_managers()
            .build()
            .expect("test server should build");
        let info = handle.info();

        let initial_nonce = random::byte_string(32);
        let mut session = Session::create(
            info,
            NodeId::new(0, 1),
            1,
            60_000,
            0,
            0,
            UAString::from("opc.tcp://localhost"),
            "http://opcfoundation.org/UA/SecurityPolicy#None".to_string(),
            IdentityToken::None,
            None,
            initial_nonce.clone(),
            UAString::from("nonce-check-test"),
            ApplicationDescription::default(),
            MessageSecurityMode::None,
        );

        assert!(nonce_still_current(&session, &initial_nonce));

        // Simulates a concurrent, intervening ActivateSession completing and rotating the
        // nonce while this activation's own authentication step was in flight.
        let rotated_nonce = random::byte_string(32);
        assert_ne!(initial_nonce, rotated_nonce);
        session.activate(
            1,
            rotated_nonce.clone(),
            IdentityToken::None,
            None,
            UserToken("someone-else".to_string()),
        );

        assert!(
            !nonce_still_current(&session, &initial_nonce),
            "a rotated nonce must not still compare equal to the stale, pre-rotation snapshot"
        );
        assert!(nonce_still_current(&session, &rotated_nonce));
    }
}
