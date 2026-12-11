use std::fmt;

use opaque_ke::{
    ciphersuite::CipherSuite,
    ksf::Identity,
    rand::{CryptoRng, RngCore},
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::{Zeroize, Zeroizing};

use crate::{error::CryptoError, guarded::GuardedSecret, kdf::DerivedKey};

pub const OPAQUE_KEY_LEN: usize = 64;

fn seal_opaque_secret(raw: &[u8]) -> Result<GuardedSecret<OPAQUE_KEY_LEN>, CryptoError> {
    if raw.len() != OPAQUE_KEY_LEN {
        return Err(CryptoError::OperationFailed);
    }
    let mut buf = [0u8; OPAQUE_KEY_LEN];
    buf.copy_from_slice(raw);
    let guarded = GuardedSecret::new(&mut buf);
    buf.zeroize();
    guarded
}

struct RingRng(SystemRandom);

impl RingRng {
    fn try_new() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let mut probe = [0u8; 1];
        rng.fill(&mut probe)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(Self(rng))
    }
}

impl RngCore for RingRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.0.fill(dest).is_err() {
            std::process::abort();
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), opaque_ke::rand::Error> {
        self.0.fill(dest).map_err(|_| {
            let code = std::num::NonZeroU32::MIN;
            opaque_ke::rand::Error::from(code)
        })
    }
}

impl CryptoRng for RingRng {}

#[derive(Debug)]
pub struct OtterOpaqueSuite;

impl CipherSuite for OtterOpaqueSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = Identity;
}

pub struct OpaqueServerKeypair(ServerSetup<OtterOpaqueSuite>);

impl fmt::Debug for OpaqueServerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueServerKeypair([REDACTED])")
    }
}

impl OpaqueServerKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut rng = RingRng::try_new()?;
        Ok(Self(ServerSetup::<OtterOpaqueSuite>::new(&mut rng)))
    }

    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoError> {
        ServerSetup::<OtterOpaqueSuite>::deserialize(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidInput)
    }

    pub fn start_registration(
        &self,
        request_bytes: &[u8],
        account_id: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let req = RegistrationRequest::deserialize(request_bytes)
            .map_err(|_| CryptoError::InvalidInput)?;
        let res = ServerRegistration::<OtterOpaqueSuite>::start(&self.0, req, account_id)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(res.message.serialize().to_vec())
    }

    pub fn finish_registration(upload_bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let upload = RegistrationUpload::<OtterOpaqueSuite>::deserialize(upload_bytes)
            .map_err(|_| CryptoError::InvalidInput)?;
        let record = ServerRegistration::<OtterOpaqueSuite>::finish(upload);
        Ok(record.serialize().to_vec())
    }

    pub fn start_login(
        &self,
        password_file_bytes: Option<&[u8]>,
        credential_request_bytes: &[u8],
        account_id: &[u8],
    ) -> Result<(ServerLoginState, Vec<u8>), CryptoError> {
        let record = match password_file_bytes {
            Some(bytes) => Some(
                ServerRegistration::<OtterOpaqueSuite>::deserialize(bytes)
                    .map_err(|_| CryptoError::InvalidInput)?,
            ),
            None => None,
        };
        let req = CredentialRequest::deserialize(credential_request_bytes)
            .map_err(|_| CryptoError::InvalidInput)?;
        let mut rng = RingRng::try_new()?;
        let res = ServerLogin::start(
            &mut rng,
            &self.0,
            record,
            req,
            account_id,
            ServerLoginParameters::default(),
        )
        .map_err(|_| CryptoError::OperationFailed)?;
        let msg = res.message.serialize().to_vec();
        Ok((ServerLoginState(res.state), msg))
    }
}

pub struct ServerLoginState(ServerLogin<OtterOpaqueSuite>);

impl fmt::Debug for ServerLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerLoginState([REDACTED])")
    }
}

impl ServerLoginState {
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoError> {
        ServerLogin::<OtterOpaqueSuite>::deserialize(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidInput)
    }

    pub fn finish(
        self,
        finalization_bytes: &[u8],
    ) -> Result<GuardedSecret<OPAQUE_KEY_LEN>, CryptoError> {
        let fin = CredentialFinalization::deserialize(finalization_bytes)
            .map_err(|_| CryptoError::InvalidInput)?;
        let res = self
            .0
            .finish(fin, ServerLoginParameters::default())
            .map_err(|_| CryptoError::OperationFailed)?;
        seal_opaque_secret(&res.session_key)
    }
}

pub struct ClientRegState(ClientRegistration<OtterOpaqueSuite>);

impl fmt::Debug for ClientRegState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientRegState([REDACTED])")
    }
}

pub fn opaque_client_register_start(
    sync_auth_root: &DerivedKey,
) -> Result<(ClientRegState, Vec<u8>), CryptoError> {
    let mut rng = RingRng::try_new()?;
    let res = sync_auth_root.expose_read(|auth_bytes| {
        ClientRegistration::<OtterOpaqueSuite>::start(&mut rng, auth_bytes)
            .map_err(|_| CryptoError::OperationFailed)
    })??;
    let msg = res.message.serialize().to_vec();
    Ok((ClientRegState(res.state), msg))
}

impl ClientRegState {
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoError> {
        ClientRegistration::<OtterOpaqueSuite>::deserialize(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidInput)
    }

    pub fn finish(
        self,
        sync_auth_root: &DerivedKey,
        response_bytes: &[u8],
    ) -> Result<(Vec<u8>, GuardedSecret<OPAQUE_KEY_LEN>), CryptoError> {
        let resp = RegistrationResponse::deserialize(response_bytes)
            .map_err(|_| CryptoError::InvalidInput)?;
        let mut rng = RingRng::try_new()?;
        let res = sync_auth_root.expose_read(|auth_bytes| {
            self.0
                .finish(
                    &mut rng,
                    auth_bytes,
                    resp,
                    ClientRegistrationFinishParameters::default(),
                )
                .map_err(|_| CryptoError::OperationFailed)
        })??;
        Ok((
            res.message.serialize().to_vec(),
            seal_opaque_secret(&res.export_key)?,
        ))
    }
}

pub struct ClientLoginState(ClientLogin<OtterOpaqueSuite>);

impl fmt::Debug for ClientLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientLoginState([REDACTED])")
    }
}

pub struct OpaqueLoginOutput {
    pub finalization: Vec<u8>,
    pub session_key: GuardedSecret<OPAQUE_KEY_LEN>,
    pub export_key: GuardedSecret<OPAQUE_KEY_LEN>,
}

impl fmt::Debug for OpaqueLoginOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueLoginOutput")
            .field("finalization_len", &self.finalization.len())
            .field("session_key", &self.session_key)
            .field("export_key", &self.export_key)
            .finish()
    }
}

pub fn opaque_client_login_start(
    sync_auth_root: &DerivedKey,
) -> Result<(ClientLoginState, Vec<u8>), CryptoError> {
    let mut rng = RingRng::try_new()?;
    let res = sync_auth_root.expose_read(|auth_bytes| {
        ClientLogin::<OtterOpaqueSuite>::start(&mut rng, auth_bytes)
            .map_err(|_| CryptoError::OperationFailed)
    })??;
    let msg = res.message.serialize().to_vec();
    Ok((ClientLoginState(res.state), msg))
}

impl ClientLoginState {
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoError> {
        ClientLogin::<OtterOpaqueSuite>::deserialize(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidInput)
    }

    pub fn finish(
        self,
        sync_auth_root: &DerivedKey,
        response_bytes: &[u8],
    ) -> Result<OpaqueLoginOutput, CryptoError> {
        let resp = CredentialResponse::deserialize(response_bytes)
            .map_err(|_| CryptoError::InvalidInput)?;
        let mut rng = RingRng::try_new()?;
        let res = sync_auth_root.expose_read(|auth_bytes| {
            self.0
                .finish(
                    &mut rng,
                    auth_bytes,
                    resp,
                    ClientLoginFinishParameters::default(),
                )
                .map_err(|_| CryptoError::OperationFailed)
        })??;
        Ok(OpaqueLoginOutput {
            finalization: res.message.serialize().to_vec(),
            session_key: seal_opaque_secret(&res.session_key)?,
            export_key: seal_opaque_secret(&res.export_key)?,
        })
    }
}
