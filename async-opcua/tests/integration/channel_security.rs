//! Tests for what node managers can learn about the secure channel of a request, and for which
//! secure channels a session can be used on.

use std::{sync::Arc, time::Duration};

use opcua::{
    client::{Client, IdentityToken, Session},
    crypto::{
        create_signature_data, random, CertificateStore, PrivateKey, SecureChannelRole,
        SecurityPolicy, X509,
    },
    server::node_manager::RequestChannelSecurity,
    types::{
        ActivateSessionRequest, AnonymousIdentityToken, ApplicationDescription, AttributeId,
        ByteString, CloseSecureChannelRequest, CreateSessionRequest, CreateSessionResponse,
        DataValue, ExtensionObject, GetEndpointsRequest, MessageSecurityMode, NodeId, NumericRange,
        OpenSecureChannelRequest, OpenSecureChannelResponse, RequestHeader,
        SecurityTokenRequestType, SimpleBinaryEncodable, StatusCode, UserTokenType, Variant,
        WriteRequest, WriteValue,
    },
};
use opcua_client::AsyncSecureChannel;
use opcua_core::{
    comms::{
        chunker::Chunker,
        message_chunk::{MessageChunk, MessageChunkType, MessageIsFinalType},
        secure_channel::SecureChannel,
        sequence_number::SequenceNumberHandle,
        tcp_types::HelloMessage,
    },
    sync::RwLock,
    RequestMessage, ResponseMessage,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::utils::{default_client, hostname, test_server, TestNodeManager, Tester, WriteSecurity};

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

/// A connection where the messages to send are put together by the test, for requests that the
/// client does not make.
struct RawConnection {
    stream: TcpStream,
    sequence_numbers: SequenceNumberHandle,
    request_id: u32,
}

impl RawConnection {
    async fn connect(tester: &Tester) -> Self {
        let mut stream = TcpStream::connect((hostname(), tester.addr.port()))
            .await
            .unwrap();
        let hello = HelloMessage::new(&tester.endpoint(), 65535, 65535, 0, 0);
        stream.write_all(&hello.encode_to_vec()).await.unwrap();
        let mut connection = Self {
            stream,
            sequence_numbers: SequenceNumberHandle::new(true),
            request_id: 0,
        };
        let ack = connection.read_message().await.unwrap();
        assert_eq!(&ack[..3], b"ACK");
        connection
    }

    /// Read the next message, or `None` if the server closed the connection.
    async fn read_message(&mut self) -> Option<Vec<u8>> {
        let read = async {
            let mut data = vec![0u8; 8];
            self.stream.read_exact(&mut data).await.ok()?;
            let size = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
            data.resize(size, 0);
            self.stream.read_exact(&mut data[8..]).await.ok()?;
            Some(data)
        };
        tokio::time::timeout(TIMEOUT, read).await.unwrap()
    }

    /// Secure `request` using `channel`, without sending it.
    fn secure(&mut self, channel: &SecureChannel, request: impl Into<RequestMessage>) -> Vec<u8> {
        self.request_id += 1;
        let chunks = Chunker::encode(
            self.sequence_numbers.clone(),
            self.request_id,
            0,
            0,
            channel,
            &request.into(),
        )
        .unwrap();
        assert_eq!(chunks.len(), 1);
        self.sequence_numbers.increment(1);
        secure_chunk(channel, &chunks[0])
    }

    /// Secure a chunk of the given type using `channel`, without sending it.
    fn secure_chunk(
        &mut self,
        channel: &SecureChannel,
        message_type: MessageChunkType,
        is_final: MessageIsFinalType,
        body: &[u8],
    ) -> Vec<u8> {
        let chunk = MessageChunk::new(
            self.sequence_numbers.current(),
            self.request_id + 1,
            message_type,
            is_final,
            channel,
            body,
        )
        .unwrap();
        self.sequence_numbers.increment(1);
        secure_chunk(channel, &chunk)
    }

    /// Check that the connection is closed because of the type of the last message, without
    /// handling anything else.
    async fn assert_message_type_refused(&mut self) {
        let error = self.read_message().await.unwrap();
        assert_eq!(&error[..3], b"ERR");
        assert_eq!(
            u32::from_le_bytes(error[8..12].try_into().unwrap()),
            StatusCode::BadTcpMessageTypeInvalid.bits()
        );
        assert!(self.read_message().await.is_none());
    }

    async fn send(&mut self, data: &[u8]) {
        self.stream.write_all(data).await.unwrap();
    }

    /// Read a response which is secured the way `channel` is, or `None` if the connection
    /// was closed.
    async fn response(&mut self, channel: &SecureChannel) -> Option<ResponseMessage> {
        let data = self.read_message().await?;
        assert_ne!(&data[..3], b"ERR");
        let chunk = channel.verify_and_remove_security(data.into()).unwrap();
        Some(Chunker::decode(&[chunk], channel, None).unwrap())
    }

    /// Open `channel`, and check that it can be used.
    async fn open(tester: &Tester, channel: &mut SecureChannel) -> Self {
        let mut connection = Self::connect(tester).await;
        let request = open_request(channel, SecurityTokenRequestType::Issue);
        let data = connection.secure(channel, request);
        connection.send(&data).await;
        match connection.response(channel).await.unwrap() {
            ResponseMessage::OpenSecureChannel(r) => finish_open(channel, &r),
            r => panic!("unexpected response: {r:?}"),
        }
        connection.assert_usable(tester, channel).await;
        connection
    }

    async fn assert_usable(&mut self, tester: &Tester, channel: &SecureChannel) {
        let data = self.secure(channel, get_endpoints(tester));
        self.send(&data).await;
        match self.response(channel).await.unwrap() {
            ResponseMessage::GetEndpoints(_) => (),
            r => panic!("unexpected response: {r:?}"),
        }
    }
}

/// The encoded `request`, as it is put in the body of a chunk.
fn encode_body(channel: &SecureChannel, request: impl Into<RequestMessage>) -> Vec<u8> {
    let message = Chunker::encode(
        SequenceNumberHandle::new(true),
        1,
        0,
        0,
        channel,
        &request.into(),
    )
    .unwrap()
    .remove(0);
    let body_offset = message.chunk_info(channel).unwrap().body_offset;
    message.data[body_offset..].to_vec()
}

fn secure_chunk(channel: &SecureChannel, chunk: &MessageChunk) -> Vec<u8> {
    let mut data = vec![0u8; 65535];
    let size = channel.apply_security(chunk, &mut data).unwrap();
    data.truncate(size);
    data
}

/// The client side of a secure channel using the certificate of `client`.
fn client_channel(
    tester: &Tester,
    client: &Client,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
) -> SecureChannel {
    let mut channel = SecureChannel::new(
        client.certificate_store().clone(),
        SecureChannelRole::Client,
        Arc::new(RwLock::new(Default::default())),
    );
    channel.set_security_policy(policy);
    channel.set_security_mode(mode);
    channel
        .set_remote_cert_from_byte_string(&tester.handle.info().server_certificate_as_byte_string())
        .unwrap();
    channel
}

fn open_request(
    channel: &mut SecureChannel,
    request_type: SecurityTokenRequestType,
) -> OpenSecureChannelRequest {
    channel.begin_diffie_hellman_exchange();
    OpenSecureChannelRequest {
        request_header: RequestHeader::default(),
        client_protocol_version: 0,
        request_type,
        security_mode: channel.security_mode(),
        client_nonce: channel.local_nonce_as_byte_string(),
        requested_lifetime: 60_000,
    }
}

fn finish_open(channel: &mut SecureChannel, response: &OpenSecureChannelResponse) {
    channel.set_security_token(response.security_token.clone());
    if channel.security_policy() != SecurityPolicy::None {
        channel
            .set_remote_nonce_from_byte_string(&response.server_nonce)
            .unwrap();
        channel.derive_keys().unwrap();
    }
}

fn get_endpoints(tester: &Tester) -> GetEndpointsRequest {
    GetEndpointsRequest {
        endpoint_url: tester.endpoint().into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn renew_with_the_same_security_keeps_the_channel() {
    let (tester, _nm, _) = start().await;
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign),
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
        ),
    ] {
        let mut channel = client_channel(&tester, &tester.client, policy, mode);
        let mut connection = RawConnection::open(&tester, &mut channel).await;
        let id = channel.secure_channel_id();

        for _ in 0..2 {
            let request = open_request(&mut channel, SecurityTokenRequestType::Renew);
            let data = connection.secure(&channel, request);
            connection.send(&data).await;
            match connection.response(&channel).await.unwrap() {
                ResponseMessage::OpenSecureChannel(r) => finish_open(&mut channel, &r),
                r => panic!("unexpected response: {r:?}"),
            }
            assert_eq!(channel.secure_channel_id(), id);
            connection.assert_usable(&tester, &channel).await;
        }
    }
}

/// Renew a channel opened with Basic256Sha256 and SignAndEncrypt using `renewal`, and check that
/// this is refused and the connection closed, without handling what is sent after it.
async fn assert_renew_refused(tester: &Tester, renewal: SecureChannel, expected: StatusCode) {
    let channel = client_channel(
        tester,
        &tester.client,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    );
    assert_second_open_refused(
        tester,
        channel,
        renewal,
        SecurityTokenRequestType::Renew,
        expected,
    )
    .await;
}

/// Open `channel`, then send another open request of the given type on the same connection
/// using `second`, and check that this is refused and the connection closed, without handling
/// what is sent after it.
async fn assert_second_open_refused(
    tester: &Tester,
    mut channel: SecureChannel,
    mut second: SecureChannel,
    request_type: SecurityTokenRequestType,
    expected: StatusCode,
) {
    let mut connection = RawConnection::open(tester, &mut channel).await;

    second.set_secure_channel_id(channel.secure_channel_id());
    let request = open_request(&mut second, request_type);
    let mut data = connection.secure(&second, request);
    data.extend(connection.secure(&channel, get_endpoints(tester)));
    connection.send(&data).await;

    // The fault is secured the way the channel was before the request.
    assert_fault(connection.response(&channel).await.unwrap(), expected);
    assert!(connection.response(&channel).await.is_none());
}

#[tokio::test]
async fn renew_with_another_security_policy_is_refused() {
    let (tester, _nm, _) = start().await;
    for (policy, mode) in [
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::None, MessageSecurityMode::None),
        (SecurityPolicy::None, MessageSecurityMode::SignAndEncrypt),
    ] {
        let renewal = client_channel(&tester, &tester.client, policy, mode);
        assert_renew_refused(&tester, renewal, StatusCode::BadSecurityChecksFailed).await;
    }
}

#[tokio::test]
async fn renew_with_another_security_mode_is_refused() {
    let (tester, _nm, _) = start().await;
    let renewal = client_channel(
        &tester,
        &tester.client,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::Sign,
    );
    assert_renew_refused(&tester, renewal, StatusCode::BadSecurityChecksFailed).await;
}

#[tokio::test]
async fn renew_with_another_certificate_is_refused() {
    let (tester, _nm, _) = start().await;
    let other_client = default_client(tester.test_id, false)
        .pki_dir(format!("./pki-client/{}-other", tester.test_id))
        .client()
        .unwrap();
    let renewal = client_channel(
        &tester,
        &other_client,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    );
    assert_renew_refused(&tester, renewal, StatusCode::BadSecurityChecksFailed).await;
}

#[tokio::test]
async fn secure_channel_can_only_be_issued_once_per_connection() {
    let (tester, _nm, _) = start().await;
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
    ] {
        assert_second_open_refused(
            &tester,
            client_channel(&tester, &tester.client, policy, mode),
            client_channel(&tester, &tester.client, policy, mode),
            SecurityTokenRequestType::Issue,
            StatusCode::BadSecurityChecksFailed,
        )
        .await;
    }
}

/// A connection with an open, encrypted channel.
async fn open_encrypted(tester: &Tester) -> (RawConnection, SecureChannel) {
    let mut channel = client_channel(
        tester,
        &tester.client,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    );
    let connection = RawConnection::open(tester, &mut channel).await;
    (connection, channel)
}

#[tokio::test]
async fn incomplete_renew_closes_the_connection() {
    let (tester, _nm, _) = start().await;
    for is_final in [
        MessageIsFinalType::Intermediate,
        MessageIsFinalType::FinalError,
    ] {
        for (policy, mode) in [
            (SecurityPolicy::None, MessageSecurityMode::None),
            (
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt,
            ),
        ] {
            let (mut connection, channel) = open_encrypted(&tester).await;
            let mut renewal = client_channel(&tester, &tester.client, policy, mode);
            renewal.set_secure_channel_id(channel.secure_channel_id());

            let mut data = connection.secure_chunk(
                &renewal,
                MessageChunkType::OpenSecureChannel,
                is_final,
                &[0; 8],
            );
            data.extend(connection.secure(&channel, get_endpoints(&tester)));
            connection.send(&data).await;
            connection.assert_message_type_refused().await;
        }
    }
}

#[tokio::test]
async fn incomplete_issue_closes_the_connection() {
    let (tester, _nm, _) = start().await;
    for is_final in [
        MessageIsFinalType::Intermediate,
        MessageIsFinalType::FinalError,
    ] {
        let mut connection = RawConnection::connect(&tester).await;
        let channel = client_channel(
            &tester,
            &tester.client,
            SecurityPolicy::None,
            MessageSecurityMode::None,
        );
        let data = connection.secure_chunk(
            &channel,
            MessageChunkType::OpenSecureChannel,
            is_final,
            &[0; 8],
        );
        connection.send(&data).await;
        connection.assert_message_type_refused().await;
    }
}

#[tokio::test]
async fn incomplete_close_secure_channel_closes_the_connection() {
    let (tester, _nm, _) = start().await;
    for is_final in [
        MessageIsFinalType::Intermediate,
        MessageIsFinalType::FinalError,
    ] {
        let (mut connection, channel) = open_encrypted(&tester).await;
        let data = connection.secure_chunk(
            &channel,
            MessageChunkType::CloseSecureChannel,
            is_final,
            &[0; 8],
        );
        connection.send(&data).await;
        connection.assert_message_type_refused().await;
    }
}

#[tokio::test]
async fn close_secure_channel_closes_the_connection_without_an_error() {
    let (tester, _nm, _) = start().await;
    let (mut connection, channel) = open_encrypted(&tester).await;
    let data = connection.secure(&channel, CloseSecureChannelRequest::default());
    assert_eq!(&data[..4], b"CLOF");
    connection.send(&data).await;
    assert!(connection.read_message().await.is_none());
}

#[tokio::test]
async fn opening_or_closing_the_channel_within_a_message_is_refused() {
    let (tester, _nm, _) = start().await;
    for message_type in [
        MessageChunkType::OpenSecureChannel,
        MessageChunkType::CloseSecureChannel,
    ] {
        let (mut connection, channel) = open_encrypted(&tester).await;
        let mut data = connection.secure_chunk(
            &channel,
            MessageChunkType::Message,
            MessageIsFinalType::Intermediate,
            &encode_body(&channel, CloseSecureChannelRequest::default()),
        );
        data.extend(connection.secure_chunk(
            &channel,
            message_type,
            MessageIsFinalType::Final,
            &[],
        ));
        connection.send(&data).await;
        connection.assert_message_type_refused().await;
    }
}

#[tokio::test]
async fn message_in_multiple_chunks_is_handled() {
    let (tester, _nm, _) = start().await;
    let (mut connection, channel) = open_encrypted(&tester).await;
    let mut request = get_endpoints(&tester);
    request.locale_ids = Some(vec!["a".repeat(10_000).into(); 3]);
    let body = encode_body(&channel, request);

    let parts: Vec<_> = body.chunks(8000).collect();
    assert_eq!(parts.len(), 4);
    for (i, part) in parts.iter().enumerate() {
        let is_final = if i + 1 == parts.len() {
            MessageIsFinalType::Final
        } else {
            MessageIsFinalType::Intermediate
        };
        let data = connection.secure_chunk(&channel, MessageChunkType::Message, is_final, part);
        connection.send(&data).await;
    }
    match connection.response(&channel).await.unwrap() {
        ResponseMessage::GetEndpoints(_) => (),
        r => panic!("unexpected response: {r:?}"),
    }
}

#[tokio::test]
async fn request_in_a_message_of_another_type_is_refused() {
    let (tester, _nm, _) = start().await;

    for message_type in [
        MessageChunkType::OpenSecureChannel,
        MessageChunkType::CloseSecureChannel,
    ] {
        let (mut connection, channel) = open_encrypted(&tester).await;
        let body = encode_body(&channel, get_endpoints(&tester));
        let data =
            connection.secure_chunk(&channel, message_type, MessageIsFinalType::Final, &body);
        connection.send(&data).await;
        connection.assert_message_type_refused().await;
    }

    let (mut connection, channel) = open_encrypted(&tester).await;
    let body = encode_body(&channel, CloseSecureChannelRequest::default());
    let data = connection.secure_chunk(
        &channel,
        MessageChunkType::Message,
        MessageIsFinalType::Final,
        &body,
    );
    connection.send(&data).await;
    connection.assert_message_type_refused().await;
}

#[tokio::test]
async fn service_request_in_an_unsecured_open_secure_channel_message_is_refused() {
    let (tester, _nm, _) = start().await;
    let (mut connection, channel) = open_encrypted(&tester).await;

    let mut unsecured = client_channel(
        &tester,
        &tester.client,
        SecurityPolicy::None,
        MessageSecurityMode::None,
    );
    unsecured.set_secure_channel_id(channel.secure_channel_id());

    let body = encode_body(&unsecured, get_endpoints(&tester));
    let data = connection.secure_chunk(
        &unsecured,
        MessageChunkType::OpenSecureChannel,
        MessageIsFinalType::Final,
        &body,
    );
    connection.send(&data).await;
    connection.assert_message_type_refused().await;
}

#[tokio::test]
async fn open_with_a_security_mode_not_matching_the_policy_is_refused() {
    let (tester, _nm, _) = start().await;
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::Sign),
        (SecurityPolicy::None, MessageSecurityMode::SignAndEncrypt),
        (SecurityPolicy::Basic256Sha256, MessageSecurityMode::None),
    ] {
        // The message itself is always secured according to the policy.
        let mut channel = client_channel(
            &tester,
            &tester.client,
            policy,
            MessageSecurityMode::SignAndEncrypt,
        );
        let mut request = open_request(&mut channel, SecurityTokenRequestType::Issue);
        request.security_mode = mode;

        let mut connection = RawConnection::connect(&tester).await;
        let data = connection.secure(&channel, request);
        connection.send(&data).await;

        // No channel was opened, so the fault is not secured.
        let unsecured = client_channel(
            &tester,
            &tester.client,
            SecurityPolicy::None,
            MessageSecurityMode::None,
        );
        assert_fault(
            connection.response(&unsecured).await.unwrap(),
            StatusCode::BadSecurityModeRejected,
        );
        assert!(connection.response(&unsecured).await.is_none());
    }
}
