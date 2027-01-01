//! Tests for what node managers can learn about the secure channel of a request, and for which
//! secure channels a session can be used on.

use std::{sync::Arc, time::Duration};

use opcua::{
    client::{Client, IdentityToken, Session},
    crypto::{create_signature_data, random, CertificateStore, PrivateKey, SecurityPolicy, X509},
    server::node_manager::RequestChannelSecurity,
    types::{
        ActivateSessionRequest, AnonymousIdentityToken, ApplicationDescription, AttributeId,
        ByteString, CreateSessionRequest, CreateSessionResponse, DataValue, ExtensionObject,
        MessageSecurityMode, NodeId, NumericRange, RequestHeader, StatusCode, UserTokenType,
        Variant, WriteRequest, WriteValue,
    },
};
use opcua_client::AsyncSecureChannel;
use opcua_core::ResponseMessage;

use super::utils::{default_client, test_server, TestNodeManager, Tester, WriteSecurity};

const TIMEOUT: Duration = Duration::from_secs(10);

async fn start() -> (Tester, Arc<TestNodeManager>, NodeId) {
    let tester = Tester::new(test_server(), false).await;
    let nm = tester
        .handle
        .node_managers()
        .get_of_type::<TestNodeManager>()
        .unwrap();
    let node_id = nm.inner().next_node_id();
    (tester, nm, node_id)
}

fn write_value(node_id: &NodeId) -> WriteValue {
    WriteValue {
        node_id: node_id.clone(),
        attribute_id: AttributeId::Value as u32,
        index_range: NumericRange::None,
        value: DataValue::new_now(Variant::Int32(1)),
    }
}

async fn write_once(session: &Session, node_id: &NodeId) {
    session.write(&[write_value(node_id)]).await.unwrap();
}

/// The single write recorded since the last call.
fn recorded(nm: &TestNodeManager) -> (RequestChannelSecurity, WriteSecurity) {
    let mut records = nm.inner().take_write_security();
    assert_eq!(records.len(), 1);
    let record = records.pop().unwrap();
    (record.channel.clone().unwrap(), record)
}

fn client_certificate_der(tester: &Tester) -> Vec<u8> {
    let store = tester.client.certificate_store().read();
    store.read_own_cert().unwrap().to_der().unwrap()
}

#[tokio::test]
async fn write_exposes_channel_security_of_encrypted_connection() {
    let (mut tester, nm, node_id) = start().await;
    let session = tester
        .connect_and_wait(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    write_once(&session, &node_id).await;

    let (channel, _) = recorded(&nm);
    assert_eq!(channel.security_policy, SecurityPolicy::Basic256Sha256);
    assert_eq!(channel.security_mode, MessageSecurityMode::SignAndEncrypt);
    assert_eq!(
        channel.client_certificate().unwrap().to_der().unwrap(),
        client_certificate_der(&tester)
    );
}

#[tokio::test]
async fn write_exposes_no_certificate_without_security() {
    let (mut tester, nm, node_id) = start().await;
    let session = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    write_once(&session, &node_id).await;

    let (channel, _) = recorded(&nm);
    assert_eq!(channel.security_policy, SecurityPolicy::None);
    assert_eq!(channel.security_mode, MessageSecurityMode::None);
    assert!(channel.client_certificate().is_none());
}

fn request_header(channel: &AsyncSecureChannel, auth_token: &NodeId) -> RequestHeader {
    RequestHeader {
        authentication_token: auth_token.clone(),
        timestamp: opcua::types::DateTime::now(),
        request_handle: channel.request_handle(),
        timeout_hint: TIMEOUT.as_millis() as u32,
        ..Default::default()
    }
}

/// Send a `CreateSession` request with `certificate` on the channel of `connection`.
async fn create_session(
    connection: &Session,
    endpoint_url: &str,
    certificate: &X509,
) -> ResponseMessage {
    let channel = connection.channel();
    let request = CreateSessionRequest {
        request_header: request_header(channel, &NodeId::null()),
        client_description: ApplicationDescription {
            application_uri: "x".into(),
            ..Default::default()
        },
        endpoint_url: endpoint_url.into(),
        client_nonce: random::byte_string(32),
        client_certificate: certificate.as_byte_string(),
        requested_session_timeout: 60_000.0,
        ..Default::default()
    };
    channel.send(request, TIMEOUT).await.unwrap()
}

/// Send an `ActivateSession` request on the channel of `connection`.
async fn send_activate(
    connection: &Session,
    policy: SecurityPolicy,
    private_key: &PrivateKey,
    auth_token: &NodeId,
    server_certificate: &ByteString,
    server_nonce: &ByteString,
) -> ResponseMessage {
    let channel = connection.channel();
    let policy_id = channel
        .endpoint_info()
        .endpoint
        .user_identity_tokens
        .iter()
        .flatten()
        .find(|t| t.token_type == UserTokenType::Anonymous)
        .unwrap()
        .policy_id
        .clone();
    let request = ActivateSessionRequest {
        request_header: request_header(channel, auth_token),
        client_signature: create_signature_data(
            private_key,
            policy,
            server_certificate,
            server_nonce,
        )
        .unwrap(),
        user_identity_token: ExtensionObject::from_message(AnonymousIdentityToken { policy_id }),
        ..Default::default()
    };

    channel.send(request, TIMEOUT).await.unwrap()
}

/// Activate a session on the channel of `connection`, returning the next server nonce.
async fn activate(
    connection: &Session,
    policy: SecurityPolicy,
    private_key: &PrivateKey,
    auth_token: &NodeId,
    server_certificate: &ByteString,
    server_nonce: &ByteString,
) -> ByteString {
    match send_activate(
        connection,
        policy,
        private_key,
        auth_token,
        server_certificate,
        server_nonce,
    )
    .await
    {
        ResponseMessage::ActivateSession(r) => r.server_nonce,
        r => panic!("unexpected response: {r:?}"),
    }
}

fn own_credentials(client: &Client) -> (X509, PrivateKey) {
    let store = client.certificate_store().read();
    (
        store.read_own_cert().unwrap(),
        store.read_own_pkey().unwrap(),
    )
}

fn assert_fault(response: ResponseMessage, expected: StatusCode) {
    match response {
        ResponseMessage::ServiceFault(r) => {
            assert_eq!(r.response_header.service_result, expected)
        }
        r => panic!("unexpected response: {r:?}"),
    }
}

/// Write on the channel of `connection` using the session with the given token.
async fn write_with_token(
    connection: &Session,
    auth_token: &NodeId,
    node_id: &NodeId,
) -> ResponseMessage {
    let channel = connection.channel();
    let request = WriteRequest {
        request_header: request_header(channel, auth_token),
        nodes_to_write: Some(vec![write_value(node_id)]),
    };
    channel.send(request, TIMEOUT).await.unwrap()
}

#[tokio::test]
async fn write_exposes_the_channel_a_session_was_moved_to() {
    let (mut tester, nm, node_id) = start().await;
    let first = tester
        .connect_and_wait(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::Sign,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let second = tester
        .connect_and_wait(
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    let (certificate, private_key) = {
        let store = tester.client.certificate_store().read();
        (
            store.read_own_cert().unwrap(),
            store.read_own_pkey().unwrap(),
        )
    };

    // Create a further session by hand, so that we hold what is needed to activate it.
    let created = match create_session(&first, &tester.endpoint(), &certificate).await {
        ResponseMessage::CreateSession(r) => r,
        r => panic!("unexpected response: {r:?}"),
    };

    // A new session has to be activated on the channel which created it, after that
    // it can be activated again on another one.
    let nonce = activate(
        &first,
        SecurityPolicy::Basic256Sha256,
        &private_key,
        &created.authentication_token,
        &created.server_certificate,
        &created.server_nonce,
    )
    .await;
    activate(
        &second,
        SecurityPolicy::Aes256Sha256RsaPss,
        &private_key,
        &created.authentication_token,
        &created.server_certificate,
        &nonce,
    )
    .await;

    let channel = second.channel();
    let request = WriteRequest {
        request_header: request_header(channel, &created.authentication_token),
        nodes_to_write: Some(vec![write_value(&node_id)]),
    };
    match channel.send(request, TIMEOUT).await.unwrap() {
        ResponseMessage::Write(r) => {
            assert_eq!(r.response_header.service_result, StatusCode::Good)
        }
        r => panic!("unexpected response: {r:?}"),
    }

    let (channel, record) = recorded(&nm);
    // The session still describes the channel it was created on.
    assert_eq!(record.session_mode, MessageSecurityMode::Sign);
    assert_eq!(
        record.session_policy_uri,
        SecurityPolicy::Basic256Sha256.to_uri()
    );
    // The request context describes the channel the request arrived on.
    assert_eq!(channel.security_policy, SecurityPolicy::Aes256Sha256RsaPss);
    assert_eq!(channel.security_mode, MessageSecurityMode::SignAndEncrypt);
    assert_eq!(
        channel.client_certificate().unwrap().to_der().unwrap(),
        certificate.to_der().unwrap()
    );
}

#[tokio::test]
async fn create_session_requires_the_certificate_of_the_channel() {
    let (mut tester, _nm, _) = start().await;
    let connection = tester
        .connect_and_wait(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    // Another valid certificate of the same application, which the server trusts as well.
    let description = ApplicationDescription {
        application_uri: "x".into(),
        ..Default::default()
    };
    let (other, _) = X509::cert_and_pkey(&description.into()).unwrap();
    let trusted = format!("./pki-server/{}/trusted", tester.test_id);
    std::fs::create_dir_all(&trusted).unwrap();
    std::fs::write(
        format!("{trusted}/{}", CertificateStore::cert_file_name(&other)),
        other.to_der().unwrap(),
    )
    .unwrap();

    match create_session(&connection, &tester.endpoint(), &other).await {
        ResponseMessage::ServiceFault(r) => assert_eq!(
            r.response_header.service_result,
            StatusCode::BadSecurityChecksFailed
        ),
        r => panic!("unexpected response: {r:?}"),
    }
}

/// Create a session on the channel of `connection` and activate it there. Returns the response
/// to `CreateSession` and the server nonce to use for the next activation.
async fn create_activated_session(
    tester: &Tester,
    connection: &Session,
    policy: SecurityPolicy,
) -> (CreateSessionResponse, ByteString) {
    let (certificate, private_key) = own_credentials(&tester.client);
    let created = match create_session(connection, &tester.endpoint(), &certificate).await {
        ResponseMessage::CreateSession(r) => *r,
        r => panic!("unexpected response: {r:?}"),
    };
    let nonce = activate(
        connection,
        policy,
        &private_key,
        &created.authentication_token,
        &created.server_certificate,
        &created.server_nonce,
    )
    .await;
    (created, nonce)
}

#[tokio::test]
async fn activate_session_requires_the_certificate_the_session_was_created_with() {
    let (mut tester, _nm, node_id) = start().await;
    let policy = SecurityPolicy::Basic256Sha256;
    let first = tester
        .connect_and_wait(
            policy,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    // Another client with its own certificate, which the server trusts as well.
    let mut other_client = default_client(tester.test_id, false)
        .pki_dir(format!("./pki-client/{}-other", tester.test_id))
        .client()
        .unwrap();
    let (other, event_loop) = other_client
        .connect_to_matching_endpoint(
            (
                &tester.endpoint() as &str,
                policy.to_str(),
                MessageSecurityMode::SignAndEncrypt,
            ),
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    event_loop.spawn();
    tokio::time::timeout(TIMEOUT, other.wait_for_connection())
        .await
        .unwrap();

    let (certificate, private_key) = own_credentials(&tester.client);
    let (other_certificate, _) = own_credentials(&other_client);
    assert_ne!(
        certificate.to_der().unwrap(),
        other_certificate.to_der().unwrap()
    );

    let (created, nonce) = create_activated_session(&tester, &first, policy).await;
    assert_fault(
        send_activate(
            &other,
            policy,
            &private_key,
            &created.authentication_token,
            &created.server_certificate,
            &nonce,
        )
        .await,
        StatusCode::BadSecurityChecksFailed,
    );

    // The session is still usable where it was.
    match write_with_token(&first, &created.authentication_token, &node_id).await {
        ResponseMessage::Write(r) => {
            assert_eq!(r.response_header.service_result, StatusCode::Good)
        }
        r => panic!("unexpected response: {r:?}"),
    }
}

#[tokio::test]
async fn activate_session_of_a_secured_session_requires_a_secured_channel() {
    let (mut tester, _nm, node_id) = start().await;
    let policy = SecurityPolicy::Basic256Sha256;
    let first = tester
        .connect_and_wait(
            policy,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let unsecured = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    let (_, private_key) = own_credentials(&tester.client);
    let (created, nonce) = create_activated_session(&tester, &first, policy).await;
    assert_fault(
        send_activate(
            &unsecured,
            SecurityPolicy::None,
            &private_key,
            &created.authentication_token,
            &created.server_certificate,
            &nonce,
        )
        .await,
        StatusCode::BadSecurityChecksFailed,
    );

    // The session is still usable where it was.
    match write_with_token(&first, &created.authentication_token, &node_id).await {
        ResponseMessage::Write(r) => {
            assert_eq!(r.response_header.service_result, StatusCode::Good)
        }
        r => panic!("unexpected response: {r:?}"),
    }
}

#[tokio::test]
async fn unsecured_session_can_only_be_moved_to_an_unsecured_channel() {
    let (mut tester, _nm, _) = start().await;
    let mut connections = Vec::new();
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (SecurityPolicy::None, MessageSecurityMode::None),
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
    ] {
        connections.push(
            tester
                .connect_and_wait(policy, mode, IdentityToken::Anonymous)
                .await
                .unwrap(),
        );
    }

    let (_, private_key) = own_credentials(&tester.client);
    let (created, nonce) =
        create_activated_session(&tester, &connections[0], SecurityPolicy::None).await;
    activate(
        &connections[1],
        SecurityPolicy::None,
        &private_key,
        &created.authentication_token,
        &created.server_certificate,
        &nonce,
    )
    .await;
    assert_fault(
        send_activate(
            &connections[2],
            SecurityPolicy::Basic256Sha256,
            &private_key,
            &created.authentication_token,
            &tester.handle.info().server_certificate_as_byte_string(),
            &random::byte_string(32),
        )
        .await,
        StatusCode::BadUnexpectedError,
    );
}
