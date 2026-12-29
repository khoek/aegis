use aegis_dto::protocol::{
    AegisAgentHealth, AegisAgentStatus, AegisDirectClientCertRequest,
    AegisDirectClientCertResponse, AegisDirectGatewayConfig, AegisDirectGatewayInventory,
    AegisDirectGatewayPublishRequest, AegisDirectGatewayReport, AegisDirectPeerObservation,
    AegisDirectTargetListResponse, AegisEgressConfig, AegisEgressEnableRequest,
    AegisEgressInventory, AegisEgressOutcome, AegisEgressPolicy, AegisEgressResult,
    AegisEgressStatus, AegisHost, AegisHostClientCertRequest, AegisHostListResponse,
    AegisHostMessage, AegisHostMessageLevel, AegisHostReportResponse, AegisNetworkConfig,
    AegisNetworkWireGuardConfig, AegisObservedPublicIps, AegisPrincipalGrant, AegisPutHostRequest,
    AegisPutHostSsh, AegisSatelliteCreateRequest, AegisSatelliteProvisionResponse,
};

use super::{
    AEGIS_ADMIN_SCOPE, AEGIS_READ_SCOPE, AEGIS_TOOL_CLIENT_ID, AEGIS_USER_SCOPE, AGENT_CLIENT_ID,
    AegisState, AegisStateParts, PRINCIPAL_CLIENT_CERT_TTL_SECONDS, agent_access_scopes,
    delete_agent_token, delete_direct_gateway, delete_egress, delete_enrollment, delete_host,
    delete_host_alias, delete_satellite, get_alias, get_client_ca_public_key,
    get_direct_gateway_inventory, get_egress, get_egress_inventory, get_enrollment,
    get_enrollments, get_host, get_hosts, get_network, get_network_member, get_network_members,
    get_networks, get_satellite, get_satellite_targets, get_satellites, get_server_ca_public_key,
    get_tls_root_ca_certificate, post_dns_sync, post_egress_result, post_enrollment,
    post_enrollment_activate, post_enrollment_credential, post_enrollment_heartbeat,
    post_enrollment_prepare, post_host_agent_token, post_host_alias_promote,
    post_network_member_client_cert, post_network_member_server_cert, post_satellite_client_cert,
    put_direct_gateway, put_egress, put_egress_identity, put_host, put_host_alias, put_host_report,
    put_network_member, put_satellite, satellite_status,
};
use crate::{
    aegis_store::{
        AegisAliasWriteError, AegisDirectGatewayRecord, AegisDirectWireGuardRecord,
        AegisDirectWriteError, AegisEgressSnapshot, AegisEgressWriteError,
        AegisEnrollmentPreparation, AegisEnrollmentPrepared, AegisEnrollmentRecord,
        AegisEnrollmentWriteError, AegisHostDeleteError, AegisHostRecord, AegisHostRecordSsh,
        AegisHostReportUpdate, AegisHostWriteError, AegisNetworkMemberRecord,
        AegisSatelliteBrokerUseRecord, AegisSatelliteRecord, AegisStore, AegisUserIdentity,
        enrollment_phase_rank, prepared_host_matches_enrollment, validate_current_enrollment,
    },
    config::{
        AegisConfig, ClientCaConfig, DirectClientCaConfig, ServerCaConfig, TlsCaConfig, TlsConfig,
    },
    path,
};
use aegis_dto::{
    AegisHostMode, HostAlias, HostAliases, HostId,
    protocol::{
        AegisAliasResponse, AegisEnrollment, AegisEnrollmentActivateResponse,
        AegisEnrollmentCreateRequest, AegisEnrollmentCredentialResponse,
        AegisEnrollmentHeartbeatRequest, AegisEnrollmentPhase, AegisEnrollmentPrepareRequest,
        AegisEnrollmentPrepareResponse, AegisEnrollmentSsh, AegisHostReportRequest,
        AegisMeshConfig, AegisWireGuardAddressPool, AgentTokenIssueResponse,
        AgentTokenRevokeRequest, ErrorResponse, SshCaPublicKeyResponse, SshIssueCertResponse,
        aegis_direct_cert_principal, aegis_user_cert_principal,
    },
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
    routing::{delete, get, post, put},
};
use phylax_core::{JwtConfig, JwtIssuer, ScopeSet, Subject, backend::RefreshTokenCodec};
use phylax_gcp::{RefreshSessionSubjectTransition, RefreshTokenIssueRequest};
use ssh_key::{Certificate, PublicKey, certificate::CertType};
use std::{
    collections::BTreeMap,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
};
use time::OffsetDateTime;
use tower::ServiceExt;

#[derive(Clone, Debug, PartialEq, Eq)]
struct IssuedHostRefreshSession {
    sid: String,
    host_id: HostId,
    subject: Subject,
    family_id: String,
    token_id: String,
}

#[derive(Clone)]
struct MemoryHostRefreshIssuer {
    issued: Arc<Mutex<Vec<IssuedHostRefreshSession>>>,
    host_refresh_tokens: RefreshTokenCodec,
}

impl Default for MemoryHostRefreshIssuer {
    fn default() -> Self {
        Self {
            issued: Arc::default(),
            host_refresh_tokens: RefreshTokenCodec::new("hrt", "test-refresh-pepper", 2_592_000)
                .expect("test refresh token codec should be valid"),
        }
    }
}

const TEST_CLIENT_CA_PRIVATE_KEY_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACAD9ZfkCf08dQAi3KEyjffstt6BznuDNG3DaApOXW6q3wAAAJjsNedh7DXn\nYQAAAAtzc2gtZWQyNTUxOQAAACAD9ZfkCf08dQAi3KEyjffstt6BznuDNG3DaApOXW6q3w\nAAAEDM5hn1CmwqsS5zHa5Vh5SB0TV1Um4aYf1+2EkFCztNvQP1l+QJ/Tx1ACLcoTKN9+y2\n3oHOe4M0bcNoCk5dbqrfAAAAEmtob2VrQHNhYnJldG9wLXVidQECAw==\n-----END OPENSSH PRIVATE KEY-----\n";
const TEST_SERVER_CA_PRIVATE_KEY_PEM: &str = TEST_CLIENT_CA_PRIVATE_KEY_PEM;
const TEST_USER_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAP1l+QJ/Tx1ACLcoTKN9+y23oHOe4M0bcNoCk5dbqrf user@test";
const TEST_GATEWAY_WIREGUARD_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const TEST_DIRECT_PEER_WIREGUARD_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const TEST_THIRD_WIREGUARD_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
const TEST_ISSUER_URL: &str = "https://issuer.example";
const TEST_JWT_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJrDacL3YbnqbSgqln/U3xQDJecnkbomYj2epYq1kOrs\n-----END PRIVATE KEY-----\n";
const TEST_JWT_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAKs4Q7xlLOlFhkhFnJixaYKFlK0AK1R6pMizMX68Ujcw=\n-----END PUBLIC KEY-----\n";
const TEST_API_AUDIENCE: &str = "api.example";

fn host_id(seed: &str) -> HostId {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut hasher);
    format!(
        "00000000-0000-4000-8000-{:012x}",
        hasher.finish() & 0x0000_ffff_ffff_ffff
    )
    .parse()
    .expect("test host id should parse")
}

fn aliases(primary: &str) -> HostAliases {
    HostAliases::new(vec![primary.parse().expect("test host alias should parse")])
        .expect("test aliases should be valid")
}

#[derive(Clone)]
struct MemoryStore {
    egress: Arc<Mutex<MemoryEgressState>>,
    direct_gateways: Arc<Mutex<BTreeMap<HostId, AegisDirectGatewayRecord>>>,
    satellites: Arc<Mutex<BTreeMap<String, AegisSatelliteRecord>>>,
    hosts: Arc<Mutex<BTreeMap<HostId, AegisHostRecord>>>,
    enrollments: Arc<Mutex<BTreeMap<HostId, AegisEnrollmentRecord>>>,
    aliases: Arc<Mutex<BTreeMap<HostAlias, HostId>>>,
    network_members: Arc<Mutex<BTreeMap<String, BTreeMap<HostId, AegisNetworkMemberRecord>>>>,
    users: Arc<Mutex<BTreeMap<String, AegisUserIdentity>>>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            egress: Arc::default(),
            direct_gateways: Arc::default(),
            satellites: Arc::default(),
            hosts: Arc::default(),
            enrollments: Arc::default(),
            aliases: Arc::default(),
            network_members: Arc::default(),
            users: Arc::new(Mutex::new(BTreeMap::from([(
                "user-1".to_string(),
                AegisUserIdentity {
                    user_id: "user-1".to_string(),
                    disabled: false,
                    admin: true,
                },
            )]))),
        }
    }
}

#[derive(Default)]
struct MemoryEgressState {
    generation: u64,
    policies: BTreeMap<HostId, AegisEgressPolicy>,
}

impl MemoryStore {
    fn with_hosts(hosts: Vec<AegisHostRecord>) -> Self {
        let mut entries = BTreeMap::new();
        let mut alias_entries = BTreeMap::new();
        for host in hosts {
            for alias in &host.aliases {
                alias_entries.insert(alias.clone(), host.host_id);
            }
            entries.insert(host.host_id, host);
        }
        Self {
            hosts: Arc::new(Mutex::new(entries)),
            aliases: Arc::new(Mutex::new(alias_entries)),
            ..Self::default()
        }
    }

    fn add_user(&self, user_id: &str) {
        self.users.lock().expect("lock").insert(
            user_id.to_string(),
            AegisUserIdentity {
                user_id: user_id.to_string(),
                disabled: false,
                admin: false,
            },
        );
    }

    fn set_user_disabled(&self, user_id: &str, disabled: bool) {
        self.users
            .lock()
            .expect("lock")
            .get_mut(user_id)
            .expect("user should exist")
            .disabled = disabled;
    }

    fn allocate_direct_wireguard(
        &self,
        wireguard: &AegisDirectWireGuardRecord,
        pool: &AegisWireGuardAddressPool,
    ) -> Result<AegisDirectWireGuardRecord, AegisDirectWriteError> {
        let satellites = self.satellites.lock().expect("lock");
        if let Some(existing) = satellites
            .values()
            .find(|existing| existing.wireguard.public_key == wireguard.public_key)
        {
            return Err(AegisDirectWriteError::DuplicatePublicKey {
                resource: existing.slug.clone(),
            });
        }
        let reserved_ipv4 = aegis_dto::wireguard_ipv4_for_host_id(pool, 1)
            .map_err(|error| AegisDirectWriteError::Internal(anyhow::anyhow!(error)))?;
        let reserved_ipv6 = aegis_dto::wireguard_ipv6_for_host_id(pool, 1)
            .map_err(|error| AegisDirectWriteError::Internal(anyhow::anyhow!(error)))?;
        let mut used = vec![(reserved_ipv4.as_str(), reserved_ipv6.as_str())];
        used.extend(satellites.values().map(|satellite| {
            (
                satellite.wireguard.ipv4.as_str(),
                satellite.wireguard.ipv6.as_str(),
            )
        }));
        let host_id = aegis_dto::allocate_lowest_free_wireguard_host_id(pool, used)
            .map_err(|error| AegisDirectWriteError::Internal(anyhow::anyhow!(error)))?;
        drop(satellites);
        let mut stored = wireguard.clone();
        stored.ipv4 = aegis_dto::wireguard_ipv4_for_host_id(pool, host_id)
            .map_err(|error| AegisDirectWriteError::Internal(anyhow::anyhow!(error)))?;
        stored.ipv6 = aegis_dto::wireguard_ipv6_for_host_id(pool, host_id)
            .map_err(|error| AegisDirectWriteError::Internal(anyhow::anyhow!(error)))?;
        Ok(stored)
    }

    fn write_host(&self, host: &AegisHostRecord) -> Result<AegisHostRecord, AegisHostWriteError> {
        let mut egress = self.egress.lock().expect("lock");
        let next_generation = egress.generation.checked_add(1).ok_or_else(|| {
            AegisHostWriteError::Internal(anyhow::anyhow!(
                "egress topology generation is exhausted"
            ))
        })?;
        let mut stored = host.clone();
        if let Some(existing) = self.hosts.lock().expect("lock").get(&host.host_id) {
            stored.created_unix = existing.created_unix;
        }
        self.hosts
            .lock()
            .expect("lock")
            .insert(stored.host_id, stored.clone());
        for alias in &stored.aliases {
            self.aliases
                .lock()
                .expect("lock")
                .insert(alias.clone(), stored.host_id);
        }
        egress.generation = next_generation;
        Ok(stored)
    }

    fn write_network_member(
        &self,
        network: &str,
        member: &AegisNetworkMemberRecord,
        config: &AegisNetworkConfig,
    ) -> Result<AegisNetworkMemberRecord, AegisHostWriteError> {
        let mut egress = self.egress.lock().expect("lock");
        let next_generation = egress.generation.checked_add(1).ok_or_else(|| {
            AegisHostWriteError::Internal(anyhow::anyhow!(
                "egress topology generation is exhausted"
            ))
        })?;
        let network_members = self.network_members.lock().expect("lock");
        let members = network_members.get(network);
        let existing = members
            .and_then(|members| members.get(&member.host_id))
            .cloned();
        let peers = members
            .into_iter()
            .flat_map(|members| members.values().cloned())
            .collect::<Vec<_>>();
        drop(network_members);

        let mut stored = member.clone();
        if let Some(existing) = &existing {
            stored.created_unix = existing.created_unix;
        }
        let wireguard_pool = config.wireguard.address_pool();
        crate::firestore::maybe_allocate_wireguard_identity(
            &mut stored,
            existing.as_ref(),
            &peers,
            &wireguard_pool,
        )?;
        if let Some(mesh) = config.mesh.as_ref() {
            crate::firestore::maybe_allocate_internal_addresses(
                &mut stored,
                existing.as_ref(),
                &peers,
                mesh,
            )?;
        } else {
            stored.internal_ipv4 = None;
            stored.internal_ipv6 = None;
        }
        self.network_members
            .lock()
            .expect("lock")
            .entry(network.to_string())
            .or_default()
            .insert(stored.host_id, stored.clone());
        egress.generation = next_generation;
        Ok(stored)
    }
}

#[async_trait::async_trait]
impl AegisStore for MemoryStore {
    async fn user_session_active(
        &self,
        claims: &phylax_core::AccessClaims,
        _: i64,
    ) -> anyhow::Result<bool> {
        Ok(claims.sid.as_deref() == Some("test-user-session"))
    }

    async fn fetch_aegis_user_by_id(
        &self,
        user_id: &str,
    ) -> anyhow::Result<Option<AegisUserIdentity>> {
        Ok(self.users.lock().expect("lock").get(user_id).cloned())
    }

    async fn list_aegis_enrollments(&self) -> anyhow::Result<Vec<AegisEnrollmentRecord>> {
        Ok(self
            .enrollments
            .lock()
            .expect("lock")
            .values()
            .cloned()
            .collect())
    }

    async fn fetch_aegis_enrollment(
        &self,
        host_id: &HostId,
    ) -> anyhow::Result<Option<AegisEnrollmentRecord>> {
        Ok(self.enrollments.lock().expect("lock").get(host_id).cloned())
    }

    async fn create_aegis_enrollment(
        &self,
        enrollment: &AegisEnrollmentRecord,
    ) -> Result<AegisEnrollmentRecord, AegisEnrollmentWriteError> {
        if self
            .hosts
            .lock()
            .expect("lock")
            .contains_key(&enrollment.host_id)
        {
            return Err(AegisEnrollmentWriteError::HostAlreadyExists {
                host_id: enrollment.host_id,
            });
        }
        if self
            .enrollments
            .lock()
            .expect("lock")
            .contains_key(&enrollment.host_id)
        {
            return Err(AegisEnrollmentWriteError::AlreadyExists {
                host_id: enrollment.host_id,
            });
        }
        for alias in &enrollment.aliases {
            if let Some(host_id) = self.aliases.lock().expect("lock").get(alias).copied() {
                return Err(AegisEnrollmentWriteError::AliasAlreadyAssigned {
                    alias: alias.clone(),
                    host_id,
                });
            }
            if self
                .satellites
                .lock()
                .expect("lock")
                .contains_key(alias.as_str())
            {
                return Err(AegisEnrollmentWriteError::AliasAssignedToSatellite {
                    alias: alias.clone(),
                });
            }
        }
        self.enrollments
            .lock()
            .expect("lock")
            .insert(enrollment.host_id, enrollment.clone());
        for alias in &enrollment.aliases {
            self.aliases
                .lock()
                .expect("lock")
                .insert(alias.clone(), enrollment.host_id);
        }
        Ok(enrollment.clone())
    }

    async fn replace_aegis_enrollment_credential(
        &self,
        host_id: &HostId,
        expected_session_id: Option<&str>,
        next_session_id: &str,
        updated_unix: i64,
    ) -> Result<AegisEnrollmentRecord, AegisEnrollmentWriteError> {
        let mut enrollments = self.enrollments.lock().expect("lock");
        let enrollment = enrollments
            .get_mut(host_id)
            .ok_or(AegisEnrollmentWriteError::NotFound { host_id: *host_id })?;
        if updated_unix >= enrollment.expires_unix {
            return Err(AegisEnrollmentWriteError::Expired {
                host_id: *host_id,
                expires_unix: enrollment.expires_unix,
            });
        }
        if enrollment.credential_session_id.as_deref() != expected_session_id {
            return Err(AegisEnrollmentWriteError::CredentialMismatch { host_id: *host_id });
        }
        enrollment.credential_session_id = Some(next_session_id.to_string());
        enrollment.updated_unix = updated_unix;
        Ok(enrollment.clone())
    }

    async fn update_aegis_enrollment_phase(
        &self,
        host_id: &HostId,
        credential_session_id: &str,
        phase: AegisEnrollmentPhase,
        updated_unix: i64,
    ) -> Result<AegisEnrollmentRecord, AegisEnrollmentWriteError> {
        let mut enrollments = self.enrollments.lock().expect("lock");
        let enrollment = enrollments
            .get_mut(host_id)
            .ok_or(AegisEnrollmentWriteError::NotFound { host_id: *host_id })?;
        validate_current_enrollment(enrollment, credential_session_id, updated_unix)?;
        if enrollment_phase_rank(phase) > enrollment_phase_rank(enrollment.phase) {
            enrollment.phase = phase;
        }
        enrollment.updated_unix = updated_unix;
        Ok(enrollment.clone())
    }

    async fn prepare_aegis_enrollment(
        &self,
        host_id: &HostId,
        credential_session_id: &str,
        preparation: AegisEnrollmentPreparation<'_>,
    ) -> Result<AegisEnrollmentPrepared, AegisEnrollmentWriteError> {
        let AegisEnrollmentPreparation {
            platform,
            host_public_key,
            wireguard_public_key,
            wireguard_endpoints,
            network,
            updated_unix,
        } = preparation;
        let mut enrollment = self
            .enrollments
            .lock()
            .expect("lock")
            .get(host_id)
            .cloned()
            .ok_or(AegisEnrollmentWriteError::NotFound { host_id: *host_id })?;
        validate_current_enrollment(&enrollment, credential_session_id, updated_unix)?;
        crate::aegis_store::validate_enrollment_host_public_key(&enrollment, host_public_key)?;
        let existing_host = self.hosts.lock().expect("lock").get(host_id).cloned();
        let existing_member = self
            .network_members
            .lock()
            .expect("lock")
            .get(&enrollment.network)
            .and_then(|members| members.get(host_id))
            .cloned();
        if let (Some(host), Some(member)) = (existing_host.as_ref(), existing_member.as_ref()) {
            if !host.pending
                || !member.pending
                || host.platform != platform
                || !prepared_host_matches_enrollment(&enrollment, host, member)
                || host.ssh.as_ref().and_then(|ssh| ssh.public_key.as_deref()) != host_public_key
                || member.wireguard_public_key.as_deref() != Some(wireguard_public_key)
                || member.wireguard_endpoints != wireguard_endpoints
            {
                return Err(AegisEnrollmentWriteError::InconsistentPreparedHost {
                    host_id: *host_id,
                });
            }
            enrollment.phase = AegisEnrollmentPhase::Prepared;
            enrollment.updated_unix = updated_unix;
            self.enrollments
                .lock()
                .expect("lock")
                .insert(*host_id, enrollment.clone());
            return Ok(AegisEnrollmentPrepared {
                enrollment,
                host: host.clone(),
                member: member.clone(),
            });
        }
        if existing_host.is_some() || existing_member.is_some() {
            return Err(AegisEnrollmentWriteError::InconsistentPreparedHost { host_id: *host_id });
        }
        let principal = format!("enrollment:{host_id}");
        let host = self.write_host(&AegisHostRecord {
            platform,
            host_id: *host_id,
            aliases: enrollment.aliases.clone(),
            ssh: enrollment.ssh.as_ref().map(|ssh| AegisHostRecordSsh {
                port: ssh.port,
                public_key: host_public_key.map(str::to_string),
                external_principals: ssh.external_principals.clone(),
            }),
            egress_public_key: None,
            messages: Vec::new(),
            agent: None,
            principal_grants: Vec::new(),
            ssh_lockdown_enabled: None,
            direct_gateway_report: None,
            observed_public_ips: Default::default(),
            transient: enrollment.transient,
            pending: true,
            created_unix: updated_unix,
            updated_unix,
            updated_by_principal: principal.clone(),
        })?;
        let member = self.write_network_member(
            &enrollment.network,
            &AegisNetworkMemberRecord {
                host_id: *host_id,
                mode: enrollment.mode,
                wireguard_public_key: Some(wireguard_public_key.to_string()),
                wireguard_ipv4: None,
                wireguard_ipv6: None,
                wireguard_endpoints: wireguard_endpoints.to_vec(),
                internal_ipv4: None,
                internal_ipv6: None,
                pending: true,
                created_unix: updated_unix,
                updated_unix,
                updated_by_principal: principal,
            },
            network,
        )?;
        enrollment.phase = AegisEnrollmentPhase::Prepared;
        enrollment.updated_unix = updated_unix;
        self.enrollments
            .lock()
            .expect("lock")
            .insert(*host_id, enrollment.clone());
        Ok(AegisEnrollmentPrepared {
            enrollment,
            host,
            member,
        })
    }

    async fn activate_aegis_enrollment(
        &self,
        host_id: &HostId,
        credential_session_id: &str,
        updated_unix: i64,
    ) -> Result<AegisEnrollmentPrepared, AegisEnrollmentWriteError> {
        let mut enrollment = self
            .enrollments
            .lock()
            .expect("lock")
            .get(host_id)
            .cloned()
            .ok_or(AegisEnrollmentWriteError::NotFound { host_id: *host_id })?;
        validate_current_enrollment(&enrollment, credential_session_id, updated_unix)?;
        if enrollment_phase_rank(enrollment.phase)
            < enrollment_phase_rank(AegisEnrollmentPhase::Prepared)
        {
            return Err(AegisEnrollmentWriteError::NotPrepared { host_id: *host_id });
        }
        let mut host = self
            .hosts
            .lock()
            .expect("lock")
            .get(host_id)
            .cloned()
            .ok_or(AegisEnrollmentWriteError::NotPrepared { host_id: *host_id })?;
        let mut member = self
            .network_members
            .lock()
            .expect("lock")
            .get(&enrollment.network)
            .and_then(|members| members.get(host_id))
            .cloned()
            .ok_or(AegisEnrollmentWriteError::NotPrepared { host_id: *host_id })?;
        if !host.pending
            || !member.pending
            || !prepared_host_matches_enrollment(&enrollment, &host, &member)
        {
            return Err(AegisEnrollmentWriteError::InconsistentPreparedHost { host_id: *host_id });
        }
        host.pending = false;
        host.updated_unix = updated_unix;
        member.pending = false;
        member.updated_unix = updated_unix;
        self.hosts
            .lock()
            .expect("lock")
            .insert(*host_id, host.clone());
        self.network_members
            .lock()
            .expect("lock")
            .get_mut(&enrollment.network)
            .expect("prepared network exists")
            .insert(*host_id, member.clone());
        enrollment.phase = AegisEnrollmentPhase::Activating;
        enrollment.updated_unix = updated_unix;
        self.enrollments.lock().expect("lock").remove(host_id);
        Ok(AegisEnrollmentPrepared {
            enrollment,
            host,
            member,
        })
    }

    async fn cancel_aegis_enrollment(
        &self,
        host_id: &HostId,
    ) -> Result<Option<AegisEnrollmentRecord>, AegisEnrollmentWriteError> {
        let Some(enrollment) = self.enrollments.lock().expect("lock").get(host_id).cloned() else {
            return Ok(None);
        };
        if self
            .hosts
            .lock()
            .expect("lock")
            .get(host_id)
            .is_some_and(|host| !host.pending)
            || self
                .network_members
                .lock()
                .expect("lock")
                .get(&enrollment.network)
                .and_then(|members| members.get(host_id))
                .is_some_and(|member| !member.pending)
        {
            return Err(AegisEnrollmentWriteError::InconsistentPreparedHost { host_id: *host_id });
        }
        for alias in &enrollment.aliases {
            if self.aliases.lock().expect("lock").get(alias).copied() != Some(*host_id) {
                return Err(AegisEnrollmentWriteError::InconsistentPreparedHost {
                    host_id: *host_id,
                });
            }
        }
        self.enrollments.lock().expect("lock").remove(host_id);
        self.hosts.lock().expect("lock").remove(host_id);
        if let Some(members) = self
            .network_members
            .lock()
            .expect("lock")
            .get_mut(&enrollment.network)
        {
            members.remove(host_id);
        }
        for alias in &enrollment.aliases {
            self.aliases.lock().expect("lock").remove(alias);
        }
        Ok(Some(enrollment))
    }

    async fn read_aegis_egress_snapshot(&self) -> anyhow::Result<AegisEgressSnapshot> {
        let state = self.egress.lock().expect("lock");
        Ok(AegisEgressSnapshot {
            generation: state.generation,
            policies: state.policies.values().cloned().collect(),
        })
    }

    async fn fetch_aegis_egress_policy(
        &self,
        source_host_id: &HostId,
    ) -> anyhow::Result<Option<AegisEgressPolicy>> {
        Ok(self
            .egress
            .lock()
            .expect("lock")
            .policies
            .get(source_host_id)
            .cloned())
    }

    async fn compare_and_set_aegis_egress_policy(
        &self,
        source_host_id: &HostId,
        expected_generation: u64,
        expected_revision: Option<u64>,
        replacement: Option<&AegisEgressPolicy>,
    ) -> Result<(), AegisEgressWriteError> {
        let mut state = self.egress.lock().expect("lock");
        if state.generation != expected_generation
            || state
                .policies
                .get(source_host_id)
                .map(|policy| policy.revision)
                != expected_revision
        {
            return Err(AegisEgressWriteError::ConcurrentWrite {
                source_host_id: *source_host_id,
            });
        }
        if replacement.is_some_and(|policy| {
            policy.source_host_id != *source_host_id
                || policy.revision != expected_generation.saturating_add(1)
        }) {
            return Err(AegisEgressWriteError::Internal(anyhow::anyhow!(
                "invalid replacement egress policy revision"
            )));
        }
        let next_generation = state.generation.checked_add(1).ok_or_else(|| {
            AegisEgressWriteError::Internal(anyhow::anyhow!(
                "egress topology generation is exhausted"
            ))
        })?;
        match replacement {
            Some(policy) => {
                state.policies.insert(*source_host_id, policy.clone());
            }
            None if state.policies.remove(source_host_id).is_some() => {}
            None => {
                return Err(AegisEgressWriteError::NotFound {
                    source_host_id: *source_host_id,
                });
            }
        }
        state.generation = next_generation;
        Ok(())
    }

    async fn list_aegis_direct_gateways(&self) -> anyhow::Result<Vec<AegisDirectGatewayRecord>> {
        Ok(self
            .direct_gateways
            .lock()
            .expect("lock")
            .values()
            .cloned()
            .collect())
    }

    async fn fetch_aegis_direct_gateway(
        &self,
        host_id: &HostId,
    ) -> anyhow::Result<Option<AegisDirectGatewayRecord>> {
        Ok(self
            .direct_gateways
            .lock()
            .expect("lock")
            .get(host_id)
            .cloned())
    }

    async fn put_aegis_direct_gateway(
        &self,
        gateway: &AegisDirectGatewayRecord,
    ) -> Result<AegisDirectGatewayRecord, AegisDirectWriteError> {
        if let Some((host_id, _)) =
            self.direct_gateways
                .lock()
                .expect("lock")
                .iter()
                .find(|(host_id, existing)| {
                    *host_id != &gateway.host_id
                        && existing.wireguard.public_key == gateway.wireguard.public_key
                })
        {
            return Err(AegisDirectWriteError::DuplicatePublicKey {
                resource: host_id.to_string(),
            });
        }
        let mut gateways = self.direct_gateways.lock().expect("lock");
        let mut stored = gateway.clone();
        if let Some(existing) = gateways.get(&gateway.host_id) {
            stored.created_unix = existing.created_unix;
        }
        gateways.insert(stored.host_id, stored.clone());
        Ok(stored)
    }

    async fn delete_aegis_direct_gateway(&self, host_id: &HostId) -> anyhow::Result<bool> {
        Ok(self
            .direct_gateways
            .lock()
            .expect("lock")
            .remove(host_id)
            .is_some())
    }

    async fn list_aegis_satellites(&self) -> anyhow::Result<Vec<AegisSatelliteRecord>> {
        Ok(self
            .satellites
            .lock()
            .expect("lock")
            .values()
            .cloned()
            .collect())
    }

    async fn create_aegis_satellite(
        &self,
        satellite: &AegisSatelliteRecord,
        pool: &AegisWireGuardAddressPool,
    ) -> Result<AegisSatelliteRecord, AegisDirectWriteError> {
        let satellite_exists = self
            .satellites
            .lock()
            .expect("lock")
            .contains_key(&satellite.slug);
        if satellite_exists {
            return Err(AegisDirectWriteError::AlreadyExists {
                resource: satellite.slug.clone(),
            });
        }
        let alias = HostAlias::parse(satellite.slug.clone())
            .map_err(|error| AegisDirectWriteError::Internal(anyhow::anyhow!(error)))?;
        if let Some(host_id) = self.aliases.lock().expect("lock").get(&alias).copied() {
            return Err(AegisDirectWriteError::HostAliasExists { alias, host_id });
        }
        let allocated = self.allocate_direct_wireguard(&satellite.wireguard, pool)?;
        let mut stored = satellite.clone();
        stored.wireguard = allocated;
        self.satellites
            .lock()
            .expect("lock")
            .insert(stored.slug.clone(), stored.clone());
        Ok(stored)
    }

    async fn fetch_aegis_satellite(
        &self,
        slug: &str,
    ) -> anyhow::Result<Option<AegisSatelliteRecord>> {
        Ok(self.satellites.lock().expect("lock").get(slug).cloned())
    }

    async fn record_aegis_satellite_broker_use(
        &self,
        slug: &str,
        activity: &AegisSatelliteBrokerUseRecord,
    ) -> anyhow::Result<bool> {
        let mut satellites = self.satellites.lock().expect("lock");
        let Some(satellite) = satellites.get_mut(slug) else {
            return Ok(false);
        };
        if satellite
            .broker_uses
            .get(&activity.target_host_id)
            .is_none_or(|current| activity.used_unix >= current.used_unix)
        {
            satellite
                .broker_uses
                .insert(activity.target_host_id, activity.clone());
        }
        Ok(true)
    }

    async fn delete_aegis_satellite(&self, slug: &str) -> anyhow::Result<bool> {
        Ok(self.satellites.lock().expect("lock").remove(slug).is_some())
    }

    async fn list_aegis_hosts(&self) -> anyhow::Result<Vec<AegisHostRecord>> {
        Ok(self.hosts.lock().expect("lock").values().cloned().collect())
    }

    async fn fetch_aegis_host(&self, host_id: &HostId) -> anyhow::Result<Option<AegisHostRecord>> {
        Ok(self.hosts.lock().expect("lock").get(host_id).cloned())
    }

    async fn fetch_host_id_by_alias(&self, alias: &HostAlias) -> anyhow::Result<Option<HostId>> {
        Ok(self.aliases.lock().expect("lock").get(alias).copied())
    }

    async fn resolve_enrolled_host_alias(
        &self,
        alias: &HostAlias,
    ) -> anyhow::Result<Option<HostId>> {
        let Some(host_id) = self.aliases.lock().expect("lock").get(alias).copied() else {
            return Ok(None);
        };
        if let Some(host) = self.hosts.lock().expect("lock").get(&host_id) {
            if !host.aliases.contains(alias) {
                anyhow::bail!(
                    "alias claim `{alias}` points to host `{host_id}` whose authoritative alias list does not contain it"
                );
            }
            if !host.pending {
                return Ok(Some(host_id));
            }
        }
        if let Some(enrollment) = self.enrollments.lock().expect("lock").get(&host_id) {
            if enrollment.aliases.contains(alias) {
                return Ok(None);
            }
            anyhow::bail!(
                "alias claim `{alias}` points to enrollment `{host_id}` whose authoritative alias list does not contain it"
            );
        }
        anyhow::bail!(
            "alias claim `{alias}` points to `{host_id}` without an enrolled host or enrollment"
        )
    }

    async fn add_host_alias(
        &self,
        host_id: &HostId,
        alias: &HostAlias,
        updated_by_principal: &str,
        updated_unix: i64,
    ) -> Result<AegisHostRecord, AegisAliasWriteError> {
        match self.hosts.lock().expect("lock").get(host_id) {
            None => return Err(AegisAliasWriteError::HostNotFound { host_id: *host_id }),
            Some(host) if host.pending => {
                return Err(AegisAliasWriteError::EnrollmentPending { host_id: *host_id });
            }
            Some(_) => {}
        }
        if self
            .satellites
            .lock()
            .expect("lock")
            .contains_key(alias.as_str())
        {
            return Err(AegisAliasWriteError::AssignedToSatellite {
                alias: alias.clone(),
            });
        }
        if let Some(owner) = self.aliases.lock().expect("lock").get(alias).copied()
            && owner != *host_id
        {
            return Err(AegisAliasWriteError::AlreadyAssigned {
                alias: alias.clone(),
                host_id: owner,
            });
        }
        let mut hosts = self.hosts.lock().expect("lock");
        let host = hosts
            .get_mut(host_id)
            .ok_or(AegisAliasWriteError::HostNotFound { host_id: *host_id })?;
        host.aliases = host.aliases.added(alias.clone())?;
        host.updated_by_principal = updated_by_principal.to_string();
        host.updated_unix = updated_unix;
        self.aliases
            .lock()
            .expect("lock")
            .insert(alias.clone(), *host_id);
        Ok(host.clone())
    }

    async fn promote_host_alias(
        &self,
        host_id: &HostId,
        alias: &HostAlias,
        updated_by_principal: &str,
        updated_unix: i64,
    ) -> Result<AegisHostRecord, AegisAliasWriteError> {
        let mut hosts = self.hosts.lock().expect("lock");
        let host = hosts
            .get_mut(host_id)
            .ok_or(AegisAliasWriteError::HostNotFound { host_id: *host_id })?;
        if host.pending {
            return Err(AegisAliasWriteError::EnrollmentPending { host_id: *host_id });
        }
        host.aliases =
            host.aliases
                .promoted(alias)
                .ok_or_else(|| AegisAliasWriteError::AliasNotFound {
                    host_id: *host_id,
                    alias: alias.clone(),
                })?;
        host.updated_by_principal = updated_by_principal.to_string();
        host.updated_unix = updated_unix;
        Ok(host.clone())
    }

    async fn remove_host_alias(
        &self,
        host_id: &HostId,
        alias: &HostAlias,
        updated_by_principal: &str,
        updated_unix: i64,
    ) -> Result<AegisHostRecord, AegisAliasWriteError> {
        let mut hosts = self.hosts.lock().expect("lock");
        let host = hosts
            .get_mut(host_id)
            .ok_or(AegisAliasWriteError::HostNotFound { host_id: *host_id })?;
        if host.pending {
            return Err(AegisAliasWriteError::EnrollmentPending { host_id: *host_id });
        }
        host.aliases =
            host.aliases
                .removed(alias)?
                .ok_or_else(|| AegisAliasWriteError::AliasNotFound {
                    host_id: *host_id,
                    alias: alias.clone(),
                })?;
        host.updated_by_principal = updated_by_principal.to_string();
        host.updated_unix = updated_unix;
        self.aliases.lock().expect("lock").remove(alias);
        Ok(host.clone())
    }

    async fn list_aegis_network_members(
        &self,
        network: &str,
    ) -> anyhow::Result<Vec<AegisNetworkMemberRecord>> {
        Ok(self
            .network_members
            .lock()
            .expect("lock")
            .get(network)
            .into_iter()
            .flat_map(|members| members.values().cloned())
            .collect())
    }

    async fn fetch_aegis_network_member(
        &self,
        network: &str,
        host_id: &HostId,
    ) -> anyhow::Result<Option<AegisNetworkMemberRecord>> {
        Ok(self
            .network_members
            .lock()
            .expect("lock")
            .get(network)
            .and_then(|members| members.get(host_id))
            .cloned())
    }

    async fn update_aegis_host(
        &self,
        host: &AegisHostRecord,
    ) -> Result<AegisHostRecord, AegisHostWriteError> {
        match self.hosts.lock().expect("lock").get(&host.host_id) {
            None => {
                return Err(AegisHostWriteError::NotFound {
                    host_id: host.host_id,
                });
            }
            Some(existing) if existing.pending => {
                return Err(AegisHostWriteError::EnrollmentPending {
                    host_id: host.host_id,
                });
            }
            Some(_) => {}
        }
        self.write_host(host)
    }

    async fn update_aegis_network_member(
        &self,
        network: &str,
        member: &AegisNetworkMemberRecord,
        config: &AegisNetworkConfig,
    ) -> Result<AegisNetworkMemberRecord, AegisHostWriteError> {
        let existing = self
            .network_members
            .lock()
            .expect("lock")
            .get(network)
            .and_then(|members| members.get(&member.host_id))
            .cloned();
        match existing {
            None => {
                return Err(AegisHostWriteError::NotFound {
                    host_id: member.host_id,
                });
            }
            Some(existing) if existing.pending => {
                return Err(AegisHostWriteError::EnrollmentPending {
                    host_id: member.host_id,
                });
            }
            Some(_) => {}
        }
        self.write_network_member(network, member, config)
    }

    async fn update_aegis_host_report(
        &self,
        host_id: &HostId,
        update: AegisHostReportUpdate,
    ) -> anyhow::Result<bool> {
        let mut hosts = self.hosts.lock().expect("lock");
        let Some(host) = hosts.get_mut(host_id) else {
            return Ok(false);
        };
        let direct_gateway_report = crate::aegis_store::merge_direct_gateway_handshakes(
            host.direct_gateway_report.as_ref(),
            update.direct_gateway_report,
        );
        host.messages = update.messages;
        host.agent = Some(update.agent);
        host.principal_grants = update.principal_grants;
        host.ssh_lockdown_enabled = Some(update.ssh_lockdown_enabled);
        host.direct_gateway_report = Some(direct_gateway_report);
        if let Some((ip, observed_unix)) = update.observed_public_ip {
            let ip_text = ip.to_string();
            let current = match ip {
                IpAddr::V4(_) => &mut host.observed_public_ips.ipv4,
                IpAddr::V6(_) => &mut host.observed_public_ips.ipv6,
            };
            if current.as_ref().map(|observed| observed.ip.as_str()) != Some(ip_text.as_str()) {
                *current = Some(aegis_dto::protocol::AegisObservedPublicIp {
                    ip: ip_text,
                    observed_unix,
                });
            }
        }
        Ok(true)
    }

    async fn delete_aegis_host(
        &self,
        host_id: &HostId,
        networks: &[String],
    ) -> Result<bool, AegisHostDeleteError> {
        if self
            .hosts
            .lock()
            .expect("lock")
            .get(host_id)
            .is_some_and(|host| host.pending)
        {
            return Err(AegisHostDeleteError::EnrollmentPending { host_id: *host_id });
        }
        let mut egress = self.egress.lock().expect("lock");
        let next_generation = egress.generation.checked_add(1).ok_or_else(|| {
            AegisHostDeleteError::Internal(anyhow::anyhow!(
                "egress topology generation is exhausted"
            ))
        })?;
        let mut blocking_sources = egress
            .policies
            .values()
            .filter(|policy| {
                policy.source_host_id != *host_id
                    && (policy.active_via == Some(*host_id) || policy.desired_via == Some(*host_id))
            })
            .map(|policy| policy.source_host_id)
            .collect::<Vec<_>>();
        blocking_sources.sort();
        blocking_sources.dedup();
        if !blocking_sources.is_empty() {
            return Err(AegisHostDeleteError::EgressTargetInUse {
                host_id: *host_id,
                source_host_ids: blocking_sources,
            });
        }
        let mut found = egress.policies.remove(host_id).is_some();

        if let Some(host) = self.hosts.lock().expect("lock").remove(host_id) {
            found = true;
            for alias in &host.aliases {
                self.aliases.lock().expect("lock").remove(alias);
            }
        }
        let mut members = self.network_members.lock().expect("lock");
        for network in networks {
            if let Some(network_members) = members.get_mut(network) {
                found |= network_members.remove(host_id).is_some();
            }
        }
        drop(members);

        found |= self
            .direct_gateways
            .lock()
            .expect("lock")
            .remove(host_id)
            .is_some();
        if found {
            egress.generation = next_generation;
        }
        Ok(found)
    }
}

impl super::CredentialSessionStore for MemoryHostRefreshIssuer {
    fn issue_refresh_session<'a>(
        &'a self,
        request: RefreshTokenIssueRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<super::IssuedCredentialSession>> + Send + 'a>>
    {
        Box::pin(async move {
            let issued = self.host_refresh_tokens.issue(request.now_unix)?;
            let host_id = super::aegis_host_id_from_subject(&request.subject)
                .or_else(|_| super::aegis_enrollment_host_id_from_subject(&request.subject))?;
            self.issued
                .lock()
                .expect("lock")
                .push(IssuedHostRefreshSession {
                    sid: issued.sid().to_string(),
                    host_id,
                    subject: request.subject.clone(),
                    family_id: issued.family_id().to_string(),
                    token_id: issued.token_id().to_string(),
                });
            Ok(super::IssuedCredentialSession {
                session_id: issued.sid().to_string(),
                refresh_token: issued.value().to_string(),
            })
        })
    }

    fn revoke_refresh_sessions<'a>(
        &'a self,
        subject: &'a Subject,
        _now_unix: i64,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let mut issued = self.issued.lock().expect("lock");
            let before = issued.len();
            issued.retain(|session| session.subject != *subject);
            Ok(before - issued.len())
        })
    }

    fn revoke_refresh_session<'a>(
        &'a self,
        session_id: &'a str,
        expected_subject: &'a Subject,
        _now_unix: i64,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async move {
            let mut issued = self.issued.lock().expect("lock");
            let before = issued.len();
            issued.retain(|session| {
                session.sid != session_id || session.subject != *expected_subject
            });
            Ok(before != issued.len())
        })
    }

    fn transition_refresh_session_subject<'a>(
        &'a self,
        session_id: &'a str,
        expected_subject: &'a Subject,
        next_subject: &'a Subject,
        _now_unix: i64,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<RefreshSessionSubjectTransition>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut issued = self.issued.lock().expect("lock");
            let session = issued
                .iter_mut()
                .find(|session| session.sid == session_id)
                .ok_or_else(|| anyhow::anyhow!("unknown refresh session `{session_id}`"))?;
            if session.subject == *next_subject {
                return Ok(RefreshSessionSubjectTransition::AlreadyTransitioned);
            }
            if session.subject != *expected_subject {
                anyhow::bail!("refresh session subject mismatch");
            }
            session.subject = next_subject.clone();
            Ok(RefreshSessionSubjectTransition::Transitioned)
        })
    }

    fn revoke_refresh_token<'a>(
        &'a self,
        refresh_token: &'a str,
        _now_unix: i64,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let Some(parsed) = self.host_refresh_tokens.parse(refresh_token)? else {
                return Ok(());
            };
            self.issued
                .lock()
                .expect("lock")
                .retain(|session| session.token_id != parsed.id());
            Ok(())
        })
    }
}

fn test_mesh_config() -> AegisMeshConfig {
    AegisMeshConfig {
        endpoint_port: 51_820,
        overlay_mtu: 1_360,
        subnet_ipv4: "10.75.0.0/16".to_string(),
        subnet_ipv6: "fd75::/64".to_string(),
        wireguard_subnet_ipv4: "10.75.1.0/24".to_string(),
        wireguard_subnet_ipv6: "fd75::1:0/120".to_string(),
        host_dns_suffix: Some("aegis.x.hoek.io".to_string()),
    }
}

fn test_issuer() -> JwtIssuer {
    JwtIssuer::from_config(&JwtConfig {
        iss: TEST_ISSUER_URL.to_string(),
        private_key_pem: TEST_JWT_PRIVATE_KEY_PEM.to_string(),
        public_key_pem: TEST_JWT_PUBLIC_KEY_PEM.to_string(),
        kid: "test-kid".to_string(),
        ttl_seconds: 300,
    })
    .expect("test issuer config should be valid")
}

fn test_network_config() -> AegisNetworkConfig {
    let mesh = test_mesh_config();
    AegisNetworkConfig {
        name: "aegis".to_string(),
        wireguard: AegisNetworkWireGuardConfig {
            interface: "wg-aegis".to_string(),
            endpoint_port: mesh.endpoint_port,
            mtu: 1_420,
            fwmark: 44_641,
            subnet_ipv4: mesh.wireguard_subnet_ipv4.clone(),
            subnet_ipv6: mesh.wireguard_subnet_ipv6.clone(),
        },
        mesh: Some(mesh),
        managed_ssh: true,
        host_dns_suffix: Some("aegis.x.hoek.io".to_string()),
    }
}

fn test_direct_gateway_config() -> AegisDirectGatewayConfig {
    AegisDirectGatewayConfig {
        interface: "wg-aegis-direct".to_string(),
        endpoint_port: 51_822,
        mtu: 1_420,
        fwmark: 44_641,
        subnet_ipv4: "10.77.1.0/24".to_string(),
        subnet_ipv6: "fd77::1:0/120".to_string(),
        full_tunnel_dns: Vec::new(),
    }
}

fn test_egress_config() -> AegisEgressConfig {
    AegisEgressConfig {
        network: "aegis".to_string(),
        interface: "wg-aegis-egress".to_string(),
        endpoint_port: 51_823,
        mtu: 1_280,
        fwmark: 44_641,
        routing_table: 51_823,
        main_rule_priority: 11_000,
        egress_rule_priority: 11_010,
        subnet_ipv4: "10.78.1.0/24".to_string(),
        subnet_ipv6: "fd78::1:0/120".to_string(),
        dns_subnet_ipv4: "10.78.0.0/24".to_string(),
        dns_subnet_ipv6: "fd78::/120".to_string(),
    }
}

fn test_state_with_auth(
    store: MemoryStore,
    auth: Arc<dyn super::CredentialSessionStore>,
) -> AegisState<MemoryStore> {
    AegisState::new(AegisStateParts {
        store,
        auth,
        issuer: Arc::new(test_issuer()),
        client_ca: &ClientCaConfig {
            private_key_pem: TEST_CLIENT_CA_PRIVATE_KEY_PEM.to_string(),
            passphrase: None,
            cert_ttl_seconds: 300,
        },
        direct_client_ca: &DirectClientCaConfig {
            private_key_pem: TEST_CLIENT_CA_PRIVATE_KEY_PEM.to_string(),
            passphrase: None,
        },
        server_ca: &ServerCaConfig {
            private_key_pem: TEST_SERVER_CA_PRIVATE_KEY_PEM.to_string(),
            passphrase: None,
            cert_ttl_seconds: 86_400,
        },
        tls: &TlsConfig {
            root: TlsCaConfig {
                certificate_pem:
                    "-----BEGIN CERTIFICATE-----\ntest-root\n-----END CERTIFICATE-----\n"
                        .to_string(),
                private_key_pem:
                    "-----BEGIN PRIVATE KEY-----\ntest-root-key\n-----END PRIVATE KEY-----\n"
                        .to_string(),
            },
            issuing: TlsCaConfig {
                certificate_pem:
                    "-----BEGIN CERTIFICATE-----\ntest-issuing\n-----END CERTIFICATE-----\n"
                        .to_string(),
                private_key_pem:
                    "-----BEGIN PRIVATE KEY-----\ntest-issuing-key\n-----END PRIVATE KEY-----\n"
                        .to_string(),
            },
            issuing_crl_pem: "-----BEGIN X509 CRL-----\ntest-crl\n-----END X509 CRL-----\n"
                .to_string(),
        },
        api_issuer: "https://api.hoek.io/v2",
        api_audience: TEST_API_AUDIENCE,
        user_api_audience: TEST_API_AUDIENCE,
        namespace: "test".parse().unwrap(),
        cfg: &AegisConfig {
            networks: BTreeMap::from([("aegis".to_string(), test_network_config())]),
            direct_gateway: test_direct_gateway_config(),
            egress: test_egress_config(),
            dns: None,
        },
    })
    .expect("test aegis state should build")
}

fn test_app(store: MemoryStore) -> Router {
    test_app_with_auth(store, Arc::new(MemoryHostRefreshIssuer::default()))
}

fn test_app_with_auth(store: MemoryStore, auth: Arc<dyn super::CredentialSessionStore>) -> Router {
    test_app_with_state(test_state_with_auth(store, auth))
}

fn test_app_with_state(state: AegisState<MemoryStore>) -> Router {
    Router::new().nest(
        "/v2",
        Router::new()
            .route(path::AEGIS_NETWORKS, get(get_networks))
            .route(path::AEGIS_NETWORK, get(get_network))
            .route(path::AEGIS_NETWORK_MEMBERS, get(get_network_members))
            .route(
                path::AEGIS_NETWORK_MEMBER,
                get(get_network_member).put(put_network_member),
            )
            .route(
                path::AEGIS_NETWORK_MEMBER_CLIENT_CERT,
                post(post_network_member_client_cert),
            )
            .route(
                path::AEGIS_NETWORK_MEMBER_SERVER_CERT,
                post(post_network_member_server_cert),
            )
            .route(
                path::AEGIS_DIRECT_GATEWAY,
                put(put_direct_gateway).delete(delete_direct_gateway),
            )
            .route(
                path::AEGIS_DIRECT_GATEWAY_INVENTORY,
                get(get_direct_gateway_inventory),
            )
            .route(
                path::AEGIS_EGRESS,
                get(get_egress).put(put_egress).delete(delete_egress),
            )
            .route(path::AEGIS_EGRESS_INVENTORY, get(get_egress_inventory))
            .route(path::AEGIS_EGRESS_RESULT, post(post_egress_result))
            .route(path::AEGIS_SATELLITES, get(get_satellites))
            .route(
                path::AEGIS_SATELLITE,
                get(get_satellite)
                    .put(put_satellite)
                    .delete(delete_satellite),
            )
            .route(path::AEGIS_SATELLITE_TARGETS, get(get_satellite_targets))
            .route(
                path::AEGIS_SATELLITE_CLIENT_CERT,
                post(post_satellite_client_cert),
            )
            .route(path::AEGIS_DNS_SYNC, post(post_dns_sync))
            .route(path::AEGIS_AGENT_TOKEN, delete(delete_agent_token))
            .route(path::AEGIS_HOST_REPORT, put(put_host_report))
            .route(path::AEGIS_HOSTS, get(get_hosts))
            .route(
                path::AEGIS_ENROLLMENTS,
                get(get_enrollments).post(post_enrollment),
            )
            .route(
                path::AEGIS_ENROLLMENT,
                get(get_enrollment).delete(delete_enrollment),
            )
            .route(
                path::AEGIS_ENROLLMENT_CREDENTIAL,
                post(post_enrollment_credential),
            )
            .route(
                path::AEGIS_ENROLLMENT_PREPARE,
                post(post_enrollment_prepare),
            )
            .route(
                path::AEGIS_ENROLLMENT_HEARTBEAT,
                post(post_enrollment_heartbeat),
            )
            .route(
                path::AEGIS_ENROLLMENT_ACTIVATE,
                post(post_enrollment_activate),
            )
            .route(
                path::AEGIS_HOST,
                get(get_host).put(put_host).delete(delete_host),
            )
            .route(
                path::AEGIS_HOST_ALIAS,
                put(put_host_alias).delete(delete_host_alias),
            )
            .route(
                path::AEGIS_HOST_ALIAS_PROMOTE,
                post(post_host_alias_promote),
            )
            .route(path::AEGIS_ALIAS, get(get_alias))
            .route(path::AEGIS_HOST_EGRESS, put(put_egress_identity))
            .route(path::AEGIS_HOST_AGENT_TOKEN, post(post_host_agent_token))
            .route(path::AEGIS_USER_SSH_CA, get(get_client_ca_public_key))
            .route(path::AEGIS_HOST_SSH_CA, get(get_server_ca_public_key))
            .route(path::AEGIS_TLS_ROOT_CA, get(get_tls_root_ca_certificate))
            .with_state(state),
    )
}

fn user_token(admin: bool) -> String {
    user_token_for_client(admin, AEGIS_TOOL_CLIENT_ID)
}

fn namespace_state(name: &str, store: MemoryStore) -> AegisState<MemoryStore> {
    let mut state = test_state_with_auth(store, Arc::new(MemoryHostRefreshIssuer::default()));
    state.namespace = name.parse().expect("namespace");
    state.api_audience = format!("{TEST_API_AUDIENCE}/aegis/namespaces/{name}");
    state.client_ca_key = Arc::new(
        ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .expect("namespace CA"),
    );
    state
}

#[tokio::test]
async fn namespace_membership_overrides_global_admin_claims_and_is_checked_live() {
    let alice = MemoryStore::with_hosts(vec![sample_host("alpha", 10)]);
    let bob = MemoryStore::with_hosts(vec![sample_host("alpha", 20)]);
    bob.users.lock().expect("lock").clear();
    let state = namespace_state("alice", alice.clone());
    let app = test_app_with_state(state.clone());
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", user_token(false)).parse().unwrap(),
    );
    assert!(
        super::UserAdminBearer::from_headers(&headers, &state)
            .await
            .is_ok()
    );

    let request = || {
        Request::builder()
            .uri("/v2/aegis/hosts")
            .header(AUTHORIZATION, format!("Bearer {}", user_token(true)))
            .body(Body::empty())
            .unwrap()
    };
    let response = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(StatusCode::OK, response.status());
    let hosts: AegisHostListResponse = json_body(response).await;
    assert_eq!(1, hosts.hosts.len());
    let denied = test_app_with_state(namespace_state("bob", bob))
        .oneshot(request())
        .await
        .unwrap();
    assert!(denied.status().is_client_error());

    alice.users.lock().unwrap().get_mut("user-1").unwrap().admin = false;
    assert!(
        super::UserAdminBearer::from_headers(&headers, &state)
            .await
            .is_err()
    );
    alice.users.lock().unwrap().clear();
    assert!(
        app.oneshot(request())
            .await
            .unwrap()
            .status()
            .is_client_error()
    );
}

#[tokio::test]
async fn namespace_agent_audience_rejects_foreign_inventory_and_broker_access() {
    let alice = namespace_state("alice", active_hub_store());
    let bob = namespace_state("bob", active_hub_store());
    let token = test_issuer()
        .sign_access(
            super::aegis_host_subject(&host_id("hub-a")).unwrap(),
            AGENT_CLIENT_ID,
            [&alice.api_audience],
            agent_access_scopes().unwrap(),
            Some("agent-session".into()),
        )
        .unwrap();
    let request = |path: &str| {
        Request::builder()
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let response = test_app_with_state(alice)
        .oneshot(request("/v2/aegis/hosts"))
        .await
        .unwrap();
    assert_eq!(StatusCode::OK, response.status());
    let bob_app = test_app_with_state(bob);
    for path in ["/v2/aegis/hosts", "/v2/aegis/satellites/phone/targets"] {
        assert!(
            bob_app
                .clone()
                .oneshot(request(path))
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
}

#[tokio::test]
async fn namespace_membership_and_role_gate_certificate_and_agent_credential_issuance() {
    let store = active_hub_store();
    let credentials = Arc::new(MemoryHostRefreshIssuer::default());
    let mut state = namespace_state("alice", store.clone());
    state.auth = credentials.clone();
    let app = test_app_with_state(state);
    let cert_request = || {
        json_request(
            Method::POST,
            &format!(
                "/v2/aegis/networks/aegis/members/{}/client-cert",
                host_id("hub-a")
            ),
            &user_token(true),
            &AegisHostClientCertRequest {
                ed25519_public_key: TEST_USER_PUBLIC_KEY.into(),
            },
        )
    };
    let token_request = || {
        empty_request(
            Method::POST,
            &format!("/v2/aegis/hosts/{}/agent-token", host_id("hub-a")),
            &user_token(true),
        )
    };
    assert_eq!(
        StatusCode::OK,
        app.clone().oneshot(token_request()).await.unwrap().status()
    );
    assert_eq!(1, credentials.issued.lock().unwrap().len());

    // A stale administrator claim cannot override the current namespace role.
    store.users.lock().unwrap().get_mut("user-1").unwrap().admin = false;
    assert_eq!(
        StatusCode::FORBIDDEN,
        app.clone().oneshot(token_request()).await.unwrap().status()
    );
    assert_eq!(1, credentials.issued.lock().unwrap().len());
    assert_eq!(
        StatusCode::OK,
        app.clone().oneshot(cert_request()).await.unwrap().status()
    );

    // Even an existing host login grant does not survive namespace removal.
    store.users.lock().unwrap().clear();
    for request in [cert_request(), token_request()] {
        assert_eq!(
            StatusCode::FORBIDDEN,
            app.clone().oneshot(request).await.unwrap().status()
        );
    }
    assert_eq!(1, credentials.issued.lock().unwrap().len());
}

#[tokio::test]
async fn server_certificate_issuance_rejects_foreign_and_unscoped_agent_tokens() {
    let alice = namespace_state("alice", active_hub_store());
    let bob = namespace_state("bob", active_hub_store());
    let sign = |audience: &str| {
        test_issuer()
            .sign_access(
                super::aegis_host_subject(&host_id("hub-a")).unwrap(),
                AGENT_CLIENT_ID,
                [audience],
                agent_access_scopes().unwrap(),
                Some("agent-session".into()),
            )
            .unwrap()
    };
    let own_token = sign(&alice.api_audience);
    let foreign_token = sign(&bob.api_audience);
    let unscoped_token = sign(TEST_API_AUDIENCE);
    let app = test_app_with_state(alice);
    for (token, expected) in [
        (own_token, StatusCode::OK),
        (foreign_token, StatusCode::UNAUTHORIZED),
        (unscoped_token, StatusCode::UNAUTHORIZED),
    ] {
        let request = empty_request(
            Method::POST,
            &format!(
                "/v2/aegis/networks/aegis/members/{}/server-cert",
                host_id("hub-a")
            ),
            &token,
        );
        assert_eq!(
            expected,
            app.clone().oneshot(request).await.unwrap().status()
        );
    }
}

#[tokio::test]
async fn identical_host_ids_in_namespaces_use_distinct_certificate_authorities() {
    let alice = namespace_state("alice", active_hub_store());
    let bob = namespace_state("bob", active_hub_store());
    let alice_ca = alice
        .client_ca_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256);
    let bob_ca = bob
        .client_ca_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256);
    let request = || {
        json_request(
            Method::POST,
            &format!(
                "/v2/aegis/networks/aegis/members/{}/client-cert",
                host_id("hub-a")
            ),
            &user_token(false),
            &AegisHostClientCertRequest {
                ed25519_public_key: TEST_USER_PUBLIC_KEY.into(),
            },
        )
    };
    for (state, own, foreign) in [(alice, &alice_ca, &bob_ca), (bob, &bob_ca, &alice_ca)] {
        let response = test_app_with_state(state).oneshot(request()).await.unwrap();
        assert_eq!(StatusCode::OK, response.status());
        let issued: SshIssueCertResponse = json_body(response).await;
        let certificate = Certificate::from_openssh(&issued.certificate).unwrap();
        assert!(certificate.validate([own]).is_ok());
        assert!(certificate.validate([foreign]).is_err());
    }
}

fn user_token_for_client(admin: bool, client_id: &str) -> String {
    user_token_for_client_and_subject(admin, client_id, "user-1")
}

fn user_token_for_client_and_subject(admin: bool, client_id: &str, subject: &str) -> String {
    let scopes = ScopeSet::new(
        [AEGIS_READ_SCOPE, AEGIS_USER_SCOPE]
            .into_iter()
            .chain(admin.then_some(AEGIS_ADMIN_SCOPE)),
    )
    .expect("user scopes should build");
    test_issuer()
        .sign_access(
            super::aegis_user_subject(subject).expect("user subject should build"),
            client_id,
            [TEST_API_AUDIENCE],
            scopes,
            Some("test-user-session".to_string()),
        )
        .expect("user token should sign")
}

fn agent_token(alias: Option<&str>) -> String {
    agent_token_for_client(alias, AGENT_CLIENT_ID)
}

fn agent_token_for_client(alias: Option<&str>, client_id: &str) -> String {
    let host_id = host_id(alias.expect("agent tests require a host alias"));
    test_issuer()
        .sign_access(
            super::aegis_host_subject(&host_id).expect("host subject should build"),
            client_id,
            [TEST_API_AUDIENCE],
            agent_access_scopes().expect("agent scopes should build"),
            Some("test-agent-session".to_string()),
        )
        .expect("agent token should sign")
}

fn enrollment_token(host_id: &HostId, session_id: &str) -> String {
    test_issuer()
        .sign_access(
            super::aegis_enrollment_subject(host_id).expect("enrollment subject should build"),
            AGENT_CLIENT_ID,
            [TEST_API_AUDIENCE],
            super::enrollment_access_scopes().expect("enrollment scopes should build"),
            Some(session_id.to_string()),
        )
        .expect("enrollment token should sign")
}

async fn json_body<T: serde::de::DeserializeOwned>(response: axum::response::Response) -> T {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body should collect");
    serde_json::from_slice(&bytes).expect("response body should deserialize")
}

fn sample_host(alias: &str, updated_unix: i64) -> AegisHostRecord {
    AegisHostRecord {
        platform: aegis_dto::platform::HostPlatform {
            operating_system: aegis_dto::platform::OperatingSystem::Ubuntu,
            architecture: aegis_dto::platform::Architecture::X86_64,
        },
        host_id: host_id(alias),
        aliases: aliases(alias),
        ssh: Some(AegisHostRecordSsh {
            port: Some(22),
            public_key: Some(TEST_USER_PUBLIC_KEY.to_string()),
            external_principals: Vec::new(),
        }),
        egress_public_key: None,
        messages: Vec::new(),
        agent: None,
        principal_grants: Vec::new(),
        ssh_lockdown_enabled: None,
        direct_gateway_report: None,
        observed_public_ips: AegisObservedPublicIps::default(),
        transient: false,
        pending: false,
        created_unix: 100,
        updated_unix,
        updated_by_principal: "user-1".to_string(),
    }
}

fn sample_member(alias: &str, mode: AegisHostMode, updated_unix: i64) -> AegisNetworkMemberRecord {
    AegisNetworkMemberRecord {
        host_id: host_id(alias),
        mode,
        wireguard_public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()),
        wireguard_ipv4: Some("10.75.1.42".to_string()),
        wireguard_ipv6: Some("fd75::1:2a".to_string()),
        wireguard_endpoints: Vec::new(),
        internal_ipv4: None,
        internal_ipv6: None,
        pending: false,
        created_unix: 100,
        updated_unix,
        updated_by_principal: "user-1".to_string(),
    }
}

fn sample_satellite(slug: &str) -> AegisSatelliteRecord {
    AegisSatelliteRecord {
        slug: slug.to_string(),
        credential_id: "0123456789abcdef0123456789abcdef".to_string(),
        owner_principal: "user-1".to_string(),
        wireguard: crate::aegis_store::AegisDirectWireGuardRecord {
            public_key: TEST_DIRECT_PEER_WIREGUARD_KEY.to_string(),
            ipv4: "10.77.1.2".to_string(),
            ipv6: "fd77::1:2".to_string(),
            endpoints: Vec::new(),
        },
        ssh_public_key: TEST_USER_PUBLIC_KEY.to_string(),
        created_unix: 1,
        created_by_principal: "user-1".to_string(),
        broker_uses: BTreeMap::new(),
    }
}

fn active_hub_store() -> MemoryStore {
    let mut hub = sample_host("hub-a", 10);
    hub.principal_grants = vec![AegisPrincipalGrant {
        login_principal: "ubuntu".to_string(),
        user_id: "user-1".to_string(),
    }];
    let store = MemoryStore::with_hosts(vec![hub.clone()]);
    store
        .write_network_member(
            "aegis",
            &sample_member("hub-a", AegisHostMode::Hub, 10),
            &test_network_config(),
        )
        .expect("hub network member should seed");
    store
}

fn egress_ready_store() -> MemoryStore {
    let hosts = [
        ("source", TEST_GATEWAY_WIREGUARD_KEY),
        ("target-a", TEST_DIRECT_PEER_WIREGUARD_KEY),
        ("target-b", TEST_THIRD_WIREGUARD_KEY),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (alias, egress_public_key))| {
        let mut host = sample_host(alias, index as i64 + 10);
        host.egress_public_key = Some(egress_public_key.to_string());
        host
    })
    .collect::<Vec<_>>();
    let store = MemoryStore::with_hosts(hosts.clone());
    for (index, host) in hosts.iter().enumerate() {
        let mut member = sample_member(
            host.aliases.primary().as_str(),
            AegisHostMode::Leaf,
            index as i64 + 10,
        );
        member.wireguard_public_key = Some(
            [
                TEST_GATEWAY_WIREGUARD_KEY,
                TEST_DIRECT_PEER_WIREGUARD_KEY,
                TEST_THIRD_WIREGUARD_KEY,
            ][index]
                .to_string(),
        );
        store
            .write_network_member("aegis", &member, &test_network_config())
            .expect("egress network member should seed");
    }
    store
}

fn direct_gateway_store() -> MemoryStore {
    let store = active_hub_store();
    store.direct_gateways.lock().expect("lock").insert(
        host_id("hub-a"),
        AegisDirectGatewayRecord {
            host_id: host_id("hub-a"),
            wireguard: crate::aegis_store::AegisDirectWireGuardRecord {
                public_key: TEST_GATEWAY_WIREGUARD_KEY.to_string(),
                ipv4: "10.77.1.1".to_string(),
                ipv6: "fd77::1:1".to_string(),
                endpoints: vec!["203.0.113.8".to_string()],
            },
            created_unix: 10,
            updated_unix: 10,
            updated_by_principal: "user-1".to_string(),
        },
    );
    store
}

fn json_request<T: serde::Serialize>(
    method: Method,
    uri: &str,
    token: &str,
    body: &T,
) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(body).expect("request should serialize"),
        ))
        .expect("request should build")
}

fn empty_request(method: Method, uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request should build")
}

#[tokio::test]
async fn get_hosts_requires_bearer_token() {
    let app = test_app(MemoryStore::default());
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v2/aegis/hosts")
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::UNAUTHORIZED, response.status());
}

#[tokio::test]
async fn hosts_are_a_separate_global_resource() {
    let app = test_app(MemoryStore::with_hosts(vec![
        sample_host("zeta", 20),
        sample_host("alpha", 10),
    ]));
    let token = user_token(false);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v2/aegis/hosts")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    let payload: AegisHostListResponse = json_body(response).await;
    assert_eq!(2, payload.hosts.len());
    assert_eq!(
        "alpha",
        payload.hosts[&host_id("alpha")].aliases.primary().as_str()
    );
    assert_eq!(
        "zeta",
        payload.hosts[&host_id("zeta")].aliases.primary().as_str()
    );
}

#[tokio::test]
async fn host_alias_lifecycle_preserves_identity_and_enforces_ownership() {
    let alpha_id = host_id("alpha");
    let beta: HostAlias = "beta".parse().expect("test host alias");
    let alpha: HostAlias = "alpha".parse().expect("test host alias");
    let gamma: HostAlias = "gamma".parse().expect("test host alias");
    let app = test_app(MemoryStore::with_hosts(vec![
        sample_host("alpha", 10),
        sample_host("gamma", 20),
    ]));
    let token = user_token(true);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::PUT,
            &format!("/v2{}", path::aegis_host_alias(&alpha_id, &beta)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CREATED, response.status());
    let host: AegisHost = json_body(response).await;
    assert_eq!(aliases("alpha").added(beta.clone()).unwrap(), host.aliases);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_alias(&beta)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let resolved: aegis_dto::protocol::AegisAliasResponse = json_body(response).await;
    assert_eq!(alpha_id, resolved.host_id);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::POST,
            &format!("/v2{}", path::aegis_host_alias_promote(&alpha_id, &beta)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let host: AegisHost = json_body(response).await;
    assert_eq!("beta", host.aliases.primary().as_str());

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2{}", path::aegis_host_alias(&alpha_id, &beta)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::BAD_REQUEST, response.status());

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2{}", path::aegis_host_alias(&alpha_id, &alpha)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let host: AegisHost = json_body(response).await;
    assert_eq!(aliases("beta"), host.aliases);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_alias(&alpha)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    let response = app
        .oneshot(empty_request(
            Method::PUT,
            &format!("/v2{}", path::aegis_host_alias(&alpha_id, &gamma)),
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CONFLICT, response.status());
}

#[tokio::test]
async fn alias_resolver_refuses_inconsistent_claims() {
    let alpha_id = host_id("alpha");
    let alpha_alias: HostAlias = "alpha".parse().expect("test host alias");
    let store = MemoryStore::with_hosts(vec![sample_host("alpha", 10)]);
    store
        .hosts
        .lock()
        .expect("lock")
        .get_mut(&alpha_id)
        .expect("host")
        .aliases = aliases("different");
    let response = test_app(store)
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_alias(&alpha_alias)),
            &user_token(true),
        ))
        .await
        .expect("request should be handled");
    assert_eq!(StatusCode::INTERNAL_SERVER_ERROR, response.status());
}

#[tokio::test]
async fn general_host_put_cannot_bypass_explicit_alias_operations() {
    let store = MemoryStore::with_hosts(vec![sample_host("alpha", 10)]);
    let app = test_app(store.clone());
    let response = app
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/hosts/{}", host_id("alpha")),
            &user_token(true),
            &AegisPutHostRequest {
                aliases: aliases("beta"),
                ssh: None,
                transient: false,
                pending: false,
            },
        ))
        .await
        .expect("host update should be handled");

    assert_eq!(StatusCode::CONFLICT, response.status());
    assert_eq!(
        aliases("alpha"),
        store
            .fetch_aegis_host(&host_id("alpha"))
            .await
            .expect("host read")
            .expect("host should remain")
            .aliases
    );
}

#[tokio::test]
async fn host_alias_cannot_claim_a_satellite_name() {
    let store = MemoryStore::with_hosts(vec![sample_host("alpha", 10)]);
    store
        .satellites
        .lock()
        .expect("lock")
        .insert("pocket-a".to_string(), sample_satellite("pocket-a"));
    let app = test_app(store);
    let alias = "pocket-a".parse().expect("test host alias");
    let response = app
        .oneshot(empty_request(
            Method::PUT,
            &format!("/v2{}", path::aegis_host_alias(&host_id("alpha"), &alias)),
            &user_token(true),
        ))
        .await
        .expect("alias update should be handled");

    assert_eq!(StatusCode::CONFLICT, response.status());
}

#[tokio::test]
async fn satellite_store_cannot_claim_a_host_alias() {
    let alpha_id = host_id("alpha");
    let store = MemoryStore::with_hosts(vec![sample_host("alpha", 10)]);
    let error = store
        .create_aegis_satellite(
            &sample_satellite("alpha"),
            &test_direct_gateway_config().address_pool(),
        )
        .await
        .expect_err("host aliases must remain unavailable to satellites");

    assert!(matches!(
        error,
        AegisDirectWriteError::HostAliasExists { alias, host_id }
            if alias.as_str() == "alpha" && host_id == alpha_id
    ));
}

#[tokio::test]
async fn admin_can_issue_and_revoke_agent_token_for_an_enrolled_host() {
    let issuer = MemoryHostRefreshIssuer::default();
    let app = test_app_with_auth(
        MemoryStore::with_hosts(vec![sample_host("new-host", 10)]),
        Arc::new(issuer.clone()),
    );
    let token = user_token(true);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::POST,
            &format!("/v2/aegis/hosts/{}/agent-token", host_id("new-host")),
            &token,
        ))
        .await
        .expect("token issue request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let issued: AgentTokenIssueResponse = json_body(response).await;
    assert_eq!(host_id("new-host"), issued.host_id);
    assert_eq!("user-1", issued.created_by_principal);
    assert_eq!(1, issuer.issued.lock().expect("lock").len());

    let response = app
        .oneshot(json_request(
            Method::DELETE,
            "/v2/aegis/agent/token",
            &token,
            &AgentTokenRevokeRequest {
                refresh_token: issued.refresh_token,
            },
        ))
        .await
        .expect("token revoke request should succeed");
    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert!(issuer.issued.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn enrollment_reserves_intent_then_activates_the_real_machine_identity() {
    let store = MemoryStore::default();
    store.add_user("operator-1");
    let issuer = Arc::new(MemoryHostRefreshIssuer::default());
    let app = test_app_with_auth(store.clone(), issuer.clone());
    let admin_token = user_token(true);
    let alias: HostAlias = "new-machine".parse().expect("test host alias");

    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/v2/aegis/enrollments",
            &admin_token,
            &AegisEnrollmentCreateRequest {
                aliases: HostAliases::new(vec![alias.clone()]).expect("test aliases"),
                network: "aegis".to_string(),
                mode: AegisHostMode::Hub,
                ssh: Some(AegisEnrollmentSsh {
                    port: Some(22),
                    external_principals: Vec::new(),
                }),
                transient: true,
                initial_user_id: Some("operator-1".to_string()),
                ttl_seconds: 3_600,
            },
        ))
        .await
        .expect("enrollment create should be handled");
    assert_eq!(StatusCode::CREATED, response.status());
    let enrollment: AegisEnrollment = json_body(response).await;
    let host_id = enrollment.host_id;
    assert!(!enrollment.credential_issued);
    assert!(store.hosts.lock().expect("lock").is_empty());
    assert!(store.network_members.lock().expect("lock").is_empty());

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_alias(&alias)),
            &admin_token,
        ))
        .await
        .expect("reserved alias lookup should be handled");
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_credential(&host_id)),
            &admin_token,
        ))
        .await
        .expect("first enrollment credential should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let first: AegisEnrollmentCredentialResponse = json_body(response).await;
    let first_session_id = issuer.issued.lock().expect("lock")[0].sid.clone();
    let superseded_access = enrollment_token(&host_id, &first_session_id);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_credential(&host_id)),
            &admin_token,
        ))
        .await
        .expect("replacement enrollment credential should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let replacement: AegisEnrollmentCredentialResponse = json_body(response).await;
    assert_ne!(first.refresh_token, replacement.refresh_token);
    let issued = issuer.issued.lock().expect("lock").clone();
    assert_eq!(1, issued.len());
    let current_session_id = issued[0].sid.clone();
    let enrollment_access = enrollment_token(&host_id, &current_session_id);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_enrollment(&host_id)),
            &superseded_access,
        ))
        .await
        .expect("superseded credential lookup should be handled");
    assert_eq!(StatusCode::FORBIDDEN, response.status());

    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_prepare(&host_id)),
            &enrollment_access,
            &AegisEnrollmentPrepareRequest {
                platform: aegis_dto::platform::HostPlatform {
                    operating_system: aegis_dto::platform::OperatingSystem::Ubuntu,
                    architecture: aegis_dto::platform::Architecture::X86_64,
                },
                host_public_key: None,
                wireguard_public_key: TEST_GATEWAY_WIREGUARD_KEY.to_string(),
                wireguard_endpoints: vec!["203.0.113.10".to_string()],
            },
        ))
        .await
        .expect("invalid prepare should be handled");
    assert_eq!(StatusCode::BAD_REQUEST, response.status());
    assert!(store.hosts.lock().expect("lock").is_empty());

    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_prepare(&host_id)),
            &enrollment_access,
            &AegisEnrollmentPrepareRequest {
                platform: aegis_dto::platform::HostPlatform {
                    operating_system: aegis_dto::platform::OperatingSystem::Ubuntu,
                    architecture: aegis_dto::platform::Architecture::X86_64,
                },
                host_public_key: Some(TEST_USER_PUBLIC_KEY.to_string()),
                wireguard_public_key: TEST_GATEWAY_WIREGUARD_KEY.to_string(),
                wireguard_endpoints: vec!["203.0.113.10".to_string()],
            },
        ))
        .await
        .expect("prepare should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let prepared: AegisEnrollmentPrepareResponse = json_body(response).await;
    assert!(prepared.host.pending);
    assert!(prepared.member.member.pending);
    let prepared_host_key = prepared
        .host
        .ssh
        .and_then(|ssh| ssh.public_key)
        .expect("prepared SSH enrollment should publish its host key");
    assert_eq!(
        PublicKey::from_openssh(TEST_USER_PUBLIC_KEY)
            .expect("test key")
            .key_data(),
        PublicKey::from_openssh(&prepared_host_key)
            .expect("prepared host key")
            .key_data()
    );
    assert_eq!(
        Some(TEST_GATEWAY_WIREGUARD_KEY),
        prepared
            .member
            .member
            .wireguard
            .as_ref()
            .map(|wireguard| wireguard.public_key.as_str())
    );

    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_heartbeat(&host_id)),
            &enrollment_access,
            &AegisEnrollmentHeartbeatRequest {
                phase: AegisEnrollmentPhase::InstallingAgent,
            },
        ))
        .await
        .expect("installing heartbeat should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let installing: AegisEnrollment = json_body(response).await;
    assert_eq!(AegisEnrollmentPhase::InstallingAgent, installing.phase);

    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_heartbeat(&host_id)),
            &enrollment_access,
            &AegisEnrollmentHeartbeatRequest {
                phase: AegisEnrollmentPhase::PreparingMachine,
            },
        ))
        .await
        .expect("stale heartbeat should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let stale_retry: AegisEnrollment = json_body(response).await;
    assert_eq!(AegisEnrollmentPhase::InstallingAgent, stale_retry.phase);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_alias(&alias)),
            &admin_token,
        ))
        .await
        .expect("pending alias lookup should be handled");
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2{}", path::aegis_host(&host_id)),
            &admin_token,
            &AegisPutHostRequest {
                aliases: HostAliases::new(vec![alias.clone()]).expect("test aliases"),
                ssh: Some(AegisPutHostSsh {
                    port: Some(22),
                    public_key: Some(TEST_USER_PUBLIC_KEY.to_string()),
                    external_principals: Vec::new(),
                }),
                transient: true,
                pending: true,
            },
        ))
        .await
        .expect("pending host update should be handled");
    assert_eq!(StatusCode::CONFLICT, response.status());

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2{}", path::aegis_host(&host_id)),
            &admin_token,
        ))
        .await
        .expect("pending host deletion should be handled");
    assert_eq!(StatusCode::CONFLICT, response.status());

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_activate(&host_id)),
            &enrollment_access,
        ))
        .await
        .expect("activation should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let activated: AegisEnrollmentActivateResponse = json_body(response).await;
    assert!(!activated.host.pending);
    assert!(!activated.member.member.pending);
    assert!(store.enrollments.lock().expect("lock").is_empty());
    assert_eq!(
        super::aegis_host_subject(&host_id).expect("host subject"),
        issuer.issued.lock().expect("lock")[0].subject
    );

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::POST,
            &format!("/v2{}", path::aegis_enrollment_activate(&host_id)),
            &enrollment_access,
        ))
        .await
        .expect("idempotent activation should be handled");
    assert_eq!(StatusCode::OK, response.status());

    let response = app
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2{}", path::aegis_alias(&alias)),
            &admin_token,
        ))
        .await
        .expect("active alias lookup should be handled");
    assert_eq!(StatusCode::OK, response.status());
    let resolved: AegisAliasResponse = json_body(response).await;
    assert_eq!(host_id, resolved.host_id);
}

#[tokio::test]
async fn put_host_cannot_create_an_identity_outside_enrollment() {
    let store = MemoryStore::default();
    let app = test_app(store.clone());
    let token = user_token(true);
    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/v2/aegis/hosts/{}", host_id("alpha")))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&AegisPutHostRequest {
                        aliases: aliases("alpha"),
                        ssh: Some(AegisPutHostSsh {
                            port: Some(2222),
                            public_key: Some(TEST_USER_PUBLIC_KEY.to_string()),
                            external_principals: vec!["bastion.example.com".to_string()],
                        }),
                        transient: true,
                        pending: true,
                    })
                    .expect("request should serialize"),
                ))
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");

    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body should collect");
    assert_eq!(
        StatusCode::NOT_FOUND,
        status,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        store
            .fetch_aegis_host(&host_id("alpha"))
            .await
            .expect("host lookup should succeed")
            .is_none()
    );
}

#[tokio::test]
async fn get_hosts_accepts_case_insensitive_bearer_scheme() {
    let app = test_app(MemoryStore::with_hosts(vec![sample_host("alpha", 10)]));
    let token = user_token(false);
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v2/aegis/hosts")
                .header("authorization", format!("bearer {token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
}

#[tokio::test]
async fn user_bearer_rejects_email_subjects() {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!(
            "Bearer {}",
            user_token_for_client_and_subject(false, AEGIS_TOOL_CLIENT_ID, "user@example.com")
        ))
        .expect("authorization header should parse"),
    );
    let error = super::UserBearer::from_headers(
        &headers,
        &test_state_with_auth(
            MemoryStore::default(),
            Arc::new(MemoryHostRefreshIssuer::default()),
        ),
    )
    .await
    .expect_err("email subject must be rejected");
    assert!(matches!(
        error,
        arche_web::error::ApiError::Forbidden(message)
            if message == "stable user subject required"
    ));
}

#[tokio::test]
async fn put_host_report_commits_and_returns_canonical_stable_id_grants() {
    let store = MemoryStore::with_hosts(vec![sample_host("alpha", 10)]);
    store.add_user("OpaqueUserID");
    let app = test_app(store.clone());
    let token = agent_token(Some("alpha"));
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let request = AegisHostReportRequest {
        messages: vec![AegisHostMessage {
            level: AegisHostMessageLevel::Warning,
            value: "ssh config drift".to_string(),
        }],
        agent: AegisAgentStatus {
            version: "1.2.3".to_string(),
            health: AegisAgentHealth {
                boot_id: "00000000-0000-0000-0000-000000000001".to_string(),
                reconciled_since_boot: true,
                last_reconcile_unix: Some(now as u64),
                last_reconcile_warning: None,
                last_reconcile_error: None,
                applied_aliases: Some(aliases("alpha")),
            },
            reported_unix: now,
        },
        principal_grants: vec![
            AegisPrincipalGrant {
                login_principal: "ubuntu".to_string(),
                user_id: "user-1".to_string(),
            },
            AegisPrincipalGrant {
                login_principal: "deploy".to_string(),
                user_id: "OpaqueUserID".to_string(),
            },
        ],
        ssh_lockdown_enabled: true,
        direct_gateway: AegisDirectGatewayReport {
            observed_unix: now,
            peers: Vec::new(),
        },
    };
    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/v2/aegis/hosts/{}/report", host_id("alpha")))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&request).expect("request should serialize"),
                ))
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let response: AegisHostReportResponse = json_body(response).await;
    assert_eq!(
        vec![
            AegisPrincipalGrant {
                login_principal: "deploy".to_string(),
                user_id: "OpaqueUserID".to_string(),
            },
            AegisPrincipalGrant {
                login_principal: "ubuntu".to_string(),
                user_id: "user-1".to_string(),
            },
        ],
        response.principal_grants
    );
    let stored = store
        .fetch_aegis_host(&host_id("alpha"))
        .await
        .expect("store read should succeed")
        .expect("host should exist");
    assert_eq!("ssh config drift", stored.messages[0].value);
    assert_eq!(Some(now), stored.agent.map(|agent| agent.reported_unix));
    assert_eq!(response.principal_grants, stored.principal_grants);
}

#[tokio::test]
async fn host_report_rejects_unknown_user_ids() {
    let error = super::canonicalize_principal_grants(
        &MemoryStore::default(),
        vec![AegisPrincipalGrant {
            login_principal: "ubuntu".to_string(),
            user_id: "unknown-user".to_string(),
        }],
    )
    .await
    .expect_err("unknown user must be rejected");
    assert!(matches!(
        error,
        arche_web::error::ApiError::BadRequest(message)
            if message == "unknown Aegis user id `unknown-user`"
    ));
}

#[tokio::test]
async fn host_report_rejects_non_id_principals() {
    let error = super::canonicalize_principal_grants(
        &MemoryStore::default(),
        vec![AegisPrincipalGrant {
            login_principal: "ubuntu".to_string(),
            user_id: "user@example.com".to_string(),
        }],
    )
    .await
    .expect_err("an email must not be accepted as a user id");
    assert!(matches!(
        error,
        arche_web::error::ApiError::BadRequest(message)
            if message
                == "Aegis user id must be non-empty, exact, whitespace-free, and contain no `@`"
    ));
}

#[tokio::test]
async fn put_host_rejects_unknown_ssh_principals_field() {
    let app = test_app(MemoryStore::default());
    let token = user_token(true);
    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/v2/aegis/hosts/{}", host_id("alpha")))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "mode": "leaf",
                        "ssh": {
                            "user": "ubuntu",
                            "port": 2222,
                            "public_key": TEST_USER_PUBLIC_KEY,
                            "principals": ["bastion.example.com"],
                        },
                        "wireguard": {
                            "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                            "ipv4": "10.75.1.42",
                            "ipv6": "fd75::1:2a",
                        },
                        "pending": true,
                    }))
                    .expect("request should serialize"),
                ))
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::BAD_REQUEST, response.status());
    let payload: ErrorResponse = json_body(response).await;
    assert!(!payload.error.is_empty());
}

#[tokio::test]
async fn client_and_server_cert_endpoints_return_signed_certificates() {
    let mut alpha = sample_host("alpha", 10);
    alpha.principal_grants = vec![
        AegisPrincipalGrant {
            login_principal: "root".to_string(),
            user_id: "other-user".to_string(),
        },
        AegisPrincipalGrant {
            login_principal: "ubuntu".to_string(),
            user_id: "user-1".to_string(),
        },
        AegisPrincipalGrant {
            login_principal: "deploy".to_string(),
            user_id: "user-1".to_string(),
        },
    ];
    let store = MemoryStore::with_hosts(vec![alpha.clone()]);
    store
        .write_network_member(
            "aegis",
            &sample_member("alpha", AegisHostMode::Leaf, 10),
            &test_network_config(),
        )
        .expect("network member should seed");
    let app = test_app(store);
    let agent_access_token = agent_token(Some("alpha"));

    let mut expected_client_principals = ["deploy", "ubuntu"]
        .into_iter()
        .map(|login| aegis_user_cert_principal(&host_id("alpha"), login, "user-1"))
        .collect::<Vec<_>>();
    expected_client_principals.sort();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v2/aegis/networks/aegis/members/{}/client-cert",
                    host_id("alpha")
                ))
                .header("authorization", format!("Bearer {}", user_token(false)))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&AegisHostClientCertRequest {
                        ed25519_public_key: TEST_USER_PUBLIC_KEY.to_string(),
                    })
                    .expect("request should serialize"),
                ))
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    let payload: SshIssueCertResponse = json_body(response).await;
    let cert = Certificate::from_openssh(&payload.certificate).expect("certificate should parse");
    assert_eq!(CertType::User, cert.cert_type());
    assert_eq!(
        expected_client_principals,
        cert.valid_principals()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v2/aegis/networks/aegis/members/{}/server-cert",
                    host_id("alpha")
                ))
                .header("authorization", format!("Bearer {agent_access_token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    let payload: SshIssueCertResponse = json_body(response).await;
    let cert = Certificate::from_openssh(&payload.certificate).expect("certificate should parse");
    assert_eq!(
        vec![
            "alpha",
            "alpha.aegis.x.hoek.io",
            "10.75.1.42",
            "fd75::1:2a",
            "10.75.0.1",
            "fd75::1",
        ],
        cert.valid_principals()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn disabled_users_cannot_obtain_client_certificates() {
    let store = active_hub_store();
    store.set_user_disabled("user-1", true);
    let response = test_app(store)
        .oneshot(json_request(
            Method::POST,
            &format!(
                "/v2/aegis/networks/aegis/members/{}/client-cert",
                host_id("hub-a")
            ),
            &user_token(false),
            &AegisHostClientCertRequest {
                ed25519_public_key: TEST_USER_PUBLIC_KEY.to_string(),
            },
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::FORBIDDEN, response.status());
    let error: ErrorResponse = json_body(response).await;
    assert_eq!("Aegis user is disabled", error.error);
}

#[tokio::test]
async fn direct_gateways_are_permanent_hub_resources_published_after_local_apply() {
    let store = active_hub_store();
    let app = test_app(store.clone());
    let token = user_token(true);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2/aegis/direct-gateways/{}/inventory", host_id("hub-a")),
            &agent_token(Some("hub-a")),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let inventory: AegisDirectGatewayInventory = json_body(response).await;
    assert!(inventory.enabled);
    assert!(inventory.published.is_none());
    assert!(inventory.satellites.is_empty());

    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            "/v2/aegis/satellites/pocket-a",
            &token,
            &AegisSatelliteCreateRequest {
                wireguard_public_key: TEST_DIRECT_PEER_WIREGUARD_KEY.to_string(),
                ssh_public_key: TEST_USER_PUBLIC_KEY.to_string(),
            },
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CONFLICT, response.status());
    let error: aegis_dto::protocol::ErrorResponse = json_body(response).await;
    assert_eq!(
        "satellite gateways have not reported ready: hub-a",
        error.error
    );
    assert!(store.satellites.lock().expect("lock").is_empty());

    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/direct-gateways/{}", host_id("hub-a")),
            &agent_token(Some("hub-a")),
            &AegisDirectGatewayPublishRequest {
                public_key: TEST_GATEWAY_WIREGUARD_KEY.to_string(),
                endpoints: vec!["203.0.113.8".to_string(), "2001:db8::8".to_string()],
            },
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let hub: aegis_dto::protocol::AegisDirectGateway = json_body(response).await;
    assert_eq!("10.77.1.1", hub.wireguard.ipv4);
    assert_eq!("fd77::1:1", hub.wireguard.ipv6);
    assert_eq!(
        vec!["203.0.113.8".to_string(), "2001:db8::8".to_string()],
        hub.wireguard.endpoints
    );
    assert!(
        store
            .direct_gateways
            .lock()
            .expect("lock")
            .contains_key(&host_id("hub-a")),
        "the PUT is the agent's post-apply readiness publication"
    );

    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            "/v2/aegis/satellites/pocket-a",
            &token,
            &AegisSatelliteCreateRequest {
                wireguard_public_key: TEST_DIRECT_PEER_WIREGUARD_KEY.to_string(),
                ssh_public_key: TEST_USER_PUBLIC_KEY.to_string(),
            },
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CREATED, response.status());
    let provision: AegisSatelliteProvisionResponse = json_body(response).await;
    assert!(provision.gateways.contains_key(&host_id("hub-a")));

    let second_hub = sample_host("hub-b", 11);
    let mut second_member = sample_member("hub-b", AegisHostMode::Hub, 11);
    second_member.wireguard_public_key =
        Some("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=".to_string());
    second_member.wireguard_ipv4 = Some("10.75.1.43".to_string());
    second_member.wireguard_ipv6 = Some("fd75::1:2b".to_string());
    store
        .write_host(&second_hub)
        .expect("second hub host should seed");
    store
        .write_network_member("aegis", &second_member, &test_network_config())
        .expect("second hub network member should seed");
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/direct-gateways/{}", host_id("hub-b")),
            &agent_token(Some("hub-b")),
            &AegisDirectGatewayPublishRequest {
                public_key: TEST_GATEWAY_WIREGUARD_KEY.to_string(),
                endpoints: vec!["203.0.113.9".to_string()],
            },
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CONFLICT, response.status());

    store
        .hosts
        .lock()
        .expect("lock")
        .get_mut(&host_id("hub-a"))
        .expect("hub should exist")
        .ssh
        .as_mut()
        .expect("hub should publish ssh")
        .port = Some(2222);
    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            &format!("/v2/aegis/direct-gateways/{}/inventory", host_id("hub-a")),
            &agent_token(Some("hub-a")),
        ))
        .await
        .expect("request should succeed");
    let inventory: AegisDirectGatewayInventory = json_body(response).await;
    assert!(!inventory.enabled);
    assert!(inventory.published.is_some());

    let response = app
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2/aegis/direct-gateways/{}", host_id("hub-a")),
            &agent_token(Some("hub-a")),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert!(
        !store
            .direct_gateways
            .lock()
            .expect("lock")
            .contains_key(&host_id("hub-a"))
    );
}

#[tokio::test]
async fn satellite_provisioning_is_global_direct_certificate_authenticated_and_revocable() {
    let store = direct_gateway_store();
    let app = test_app(store.clone());
    let token = user_token(true);
    let request = AegisSatelliteCreateRequest {
        wireguard_public_key: TEST_DIRECT_PEER_WIREGUARD_KEY.to_string(),
        ssh_public_key: TEST_USER_PUBLIC_KEY.to_string(),
    };
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            "/v2/aegis/satellites/pocket-a",
            &token,
            &request,
        ))
        .await
        .expect("request should succeed");
    if response.status() != StatusCode::CREATED {
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("error response body should collect");
        panic!(
            "satellite creation returned {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    let provision: AegisSatelliteProvisionResponse = json_body(response).await;
    assert!(provision.gateways.contains_key(&host_id("hub-a")));
    let gateway_token = agent_token(Some("hub-a"));
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            "/v2/aegis/satellites/pocket-a",
            &token,
            &request,
        ))
        .await
        .expect("idempotent provisioning request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let resumed: AegisSatelliteProvisionResponse = json_body(response).await;
    assert!(resumed.gateways.contains_key(&host_id("hub-a")));
    assert_eq!("user-1", provision.satellite.owner_principal);
    assert_eq!("10.77.1.2", provision.satellite.wireguard.ipv4);
    assert_eq!("fd77::1:2", provision.satellite.wireguard.ipv6);
    PublicKey::from_openssh(&provision.server_ca_public_key).expect("server CA key should parse");
    let certificate = Certificate::from_openssh(&provision.ssh_certificate)
        .expect("satellite certificate should parse");
    assert_eq!(CertType::User, certificate.cert_type());
    let credential_id = store
        .satellites
        .lock()
        .expect("lock")
        .get("pocket-a")
        .expect("satellite should be stored")
        .credential_id
        .clone();
    assert_eq!(
        vec![aegis_direct_cert_principal(&credential_id).expect("valid credential id")],
        certificate
            .valid_principals()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        Some("10.77.1.2/32,fd77::1:2/128"),
        certificate
            .critical_options()
            .get("source-address")
            .map(String::as_str)
    );
    assert_eq!(
        Some(aegis_dto::layout::SYSTEM_BINARY_PATH.to_string() + " ssh"),
        certificate.critical_options().get("force-command").cloned()
    );
    assert_eq!(
        vec!["permit-pty"],
        certificate
            .extensions()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            "/v2/aegis/satellites/pocket-a/targets",
            &gateway_token,
        ))
        .await
        .expect("target request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let targets: AegisDirectTargetListResponse = json_body(response).await;
    assert_eq!(1, targets.targets.len());
    assert_eq!(host_id("hub-a"), targets.targets[0].host_id);
    assert_eq!("hub-a", targets.targets[0].aliases.primary().as_str());
    assert_eq!(vec!["ubuntu"], targets.targets[0].login_principals);

    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/v2/aegis/satellites/pocket-a/client-cert",
            &gateway_token,
            &AegisDirectClientCertRequest {
                target_host_id: host_id("hub-a"),
                login_principal: "ubuntu".to_string(),
                ed25519_public_key: TEST_USER_PUBLIC_KEY.to_string(),
            },
        ))
        .await
        .expect("direct client certificate request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let brokered: AegisDirectClientCertResponse = json_body(response).await;
    assert_eq!(host_id("hub-a"), brokered.target.host_id);
    assert_eq!("ubuntu", brokered.login_principal);
    let brokered_certificate = Certificate::from_openssh(&brokered.certificate)
        .expect("brokered certificate should parse");
    assert_eq!(CertType::User, brokered_certificate.cert_type());
    assert_eq!(
        vec![aegis_user_cert_principal(
            &host_id("hub-a"),
            "ubuntu",
            "user-1"
        )],
        brokered_certificate
            .valid_principals()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
    assert!(
        brokered_certificate
            .valid_before()
            .saturating_sub(OffsetDateTime::now_utc().unix_timestamp() as u64)
            <= PRINCIPAL_CLIENT_CERT_TTL_SECONDS as u64
    );
    let activity = store
        .satellites
        .lock()
        .expect("lock")
        .get("pocket-a")
        .expect("satellite should remain stored")
        .broker_uses
        .get(&host_id("hub-a"))
        .expect("broker use should be recorded")
        .clone();
    assert_eq!(host_id("hub-a"), activity.gateway_host_id);
    assert_eq!(host_id("hub-a"), activity.target_host_id);
    assert!(activity.used_unix > 0);

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            "/v2/aegis/satellites/pocket-a/targets",
            &token,
        ))
        .await
        .expect("non-agent target request should be rejected");
    assert_eq!(StatusCode::FORBIDDEN, response.status());

    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            "/v2/aegis/satellites/pocket-b",
            &token,
            &request,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CONFLICT, response.status());
    let error: ErrorResponse = json_body(response).await;
    assert!(error.error.contains("WireGuard public key"));

    let response = app
        .clone()
        .oneshot(empty_request(
            Method::DELETE,
            "/v2/aegis/satellites/pocket-a",
            &token,
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert!(
        store
            .satellites
            .lock()
            .expect("lock")
            .get("pocket-a")
            .is_none()
    );
}

#[tokio::test]
async fn disabled_satellite_owners_cannot_use_persistent_broker_credentials() {
    let store = direct_gateway_store();
    store
        .satellites
        .lock()
        .expect("lock")
        .insert("pocket-a".to_string(), sample_satellite("pocket-a"));
    store.set_user_disabled("user-1", true);
    let response = test_app(store)
        .oneshot(empty_request(
            Method::GET,
            "/v2/aegis/satellites/pocket-a/targets",
            &agent_token(Some("hub-a")),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::FORBIDDEN, response.status());
    let error: ErrorResponse = json_body(response).await;
    assert_eq!("Aegis user is disabled", error.error);
}

#[tokio::test]
async fn delete_missing_host_returns_not_found() {
    let app = test_app(MemoryStore::default());
    let token = user_token(true);
    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v2/aegis/hosts/{}", host_id("missing")))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::NOT_FOUND, response.status());
    let payload: ErrorResponse = json_body(response).await;
    assert_eq!(
        format!("unknown host or network member `{}`", host_id("missing")),
        payload.error
    );
}

#[tokio::test]
async fn delete_host_cascades_to_every_network_membership() {
    let alpha = sample_host("alpha", 10);
    let store = MemoryStore::with_hosts(vec![alpha.clone()]);
    store
        .write_network_member(
            "aegis",
            &sample_member("alpha", AegisHostMode::Leaf, 10),
            &test_network_config(),
        )
        .expect("network member should seed");
    let app = test_app(store.clone());
    let token = user_token(true);

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v2/aegis/hosts/{}", host_id("alpha")))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");

    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert!(
        store
            .fetch_aegis_host(&host_id("alpha"))
            .await
            .expect("host lookup should succeed")
            .is_none()
    );
    assert!(
        store
            .fetch_aegis_network_member("aegis", &host_id("alpha"))
            .await
            .expect("network-member lookup should succeed")
            .is_none()
    );
}

#[tokio::test]
async fn orphan_delete_removes_a_network_only_member() {
    let store = MemoryStore::default();
    let mut member = sample_member("orphaned", AegisHostMode::Leaf, 10);
    member.wireguard_ipv4 = Some("10.75.1.44".to_string());
    member.wireguard_ipv6 = Some("fd75::1:2c".to_string());
    store
        .write_network_member("aegis", &member, &test_network_config())
        .expect("network-only member should seed");
    let app = test_app(store.clone());
    let response = app
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2/aegis/hosts/{}", host_id("orphaned")),
            &user_token(true),
        ))
        .await
        .expect("request should succeed");

    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert!(
        store
            .fetch_aegis_network_member("aegis", &host_id("orphaned"))
            .await
            .expect("network member lookup should succeed")
            .is_none()
    );
}

#[tokio::test]
async fn deleting_a_host_also_removes_its_direct_gateway() {
    let store = direct_gateway_store();
    let app = test_app(store.clone());
    let response = app
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2/aegis/hosts/{}", host_id("hub-a")),
            &user_token(true),
        ))
        .await
        .expect("request should succeed");

    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert!(store.direct_gateways.lock().expect("lock").is_empty());
    assert!(
        !store
            .hosts
            .lock()
            .expect("lock")
            .contains_key(&host_id("hub-a"))
    );
}

#[tokio::test]
async fn public_ca_endpoints_return_parseable_keys() {
    let app = test_app(MemoryStore::default());
    for uri in ["/v2/aegis/ssh/ca/user", "/v2/aegis/ssh/ca/host"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should succeed");
        assert_eq!(StatusCode::OK, response.status());
        let payload: SshCaPublicKeyResponse = json_body(response).await;
        let public_key =
            PublicKey::from_openssh(&payload.public_key).expect("public key should parse");
        assert_eq!(ssh_key::Algorithm::Ed25519, public_key.algorithm());
    }
}

#[tokio::test]
async fn tls_root_ca_endpoint_returns_public_pem_without_auth() {
    let app = test_app(MemoryStore::default());
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v2/aegis/tls/cas/root.pem")
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::OK, response.status());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body should collect");
    let body = String::from_utf8(body.to_vec()).expect("body should be UTF-8");
    assert_eq!(
        "-----BEGIN CERTIFICATE-----\ntest-root\n-----END CERTIFICATE-----\n",
        body
    );
}

#[tokio::test]
async fn egress_selection_needs_only_the_source_and_retains_the_old_route_until_applied() {
    let store = egress_ready_store();
    let app = test_app(store.clone());
    let uri = format!("/v2/aegis/egress/{}", host_id("source"));
    let result_uri = format!("{uri}/result");
    let inventory = app
        .clone()
        .oneshot(empty_request(
            Method::GET,
            "/v2/aegis/egress",
            &agent_token(Some("source")),
        ))
        .await
        .unwrap();
    let inventory: AegisEgressInventory = json_body(inventory).await;
    assert_eq!(3, inventory.hosts.len());
    assert!(inventory.policies.is_empty());
    let mut previous = None;
    let initial_generation = store.read_aegis_egress_snapshot().await.unwrap().generation;
    for (target, revision) in [
        ("target-a", initial_generation + 1),
        ("target-b", initial_generation + 3),
    ] {
        let response = app
            .clone()
            .oneshot(json_request(
                Method::PUT,
                &uri,
                &user_token(true),
                &AegisEgressEnableRequest {
                    via: host_id(target),
                },
            ))
            .await
            .unwrap();
        assert_eq!(StatusCode::ACCEPTED, response.status());
        let pending: AegisEgressStatus = json_body(response).await;
        let pending = pending.policy.unwrap();
        assert_eq!(previous, pending.active_via);
        assert_eq!(Some(host_id(target)), pending.desired_via);
        assert_eq!(revision, pending.revision);
        // Gateways cannot acknowledge or mutate a source's route.
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                &result_uri,
                &agent_token(Some(target)),
                &AegisEgressResult {
                    revision,
                    outcome: AegisEgressOutcome::Applied,
                },
            ))
            .await
            .unwrap();
        assert_eq!(StatusCode::FORBIDDEN, response.status());
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                &result_uri,
                &agent_token(Some("source")),
                &AegisEgressResult {
                    revision: revision + 1,
                    outcome: AegisEgressOutcome::Applied,
                },
            ))
            .await
            .unwrap();
        assert_eq!(StatusCode::CONFLICT, response.status());
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                &result_uri,
                &agent_token(Some("source")),
                &AegisEgressResult {
                    revision,
                    outcome: AegisEgressOutcome::Applied,
                },
            ))
            .await
            .unwrap();
        assert_eq!(StatusCode::OK, response.status());
        let applied: AegisEgressStatus = json_body(response).await;
        assert!(applied.policy.as_ref().unwrap().is_steady());
        previous = Some(host_id(target));
        assert_eq!(previous, applied.policy.unwrap().active_via);
    }
    let response = app
        .clone()
        .oneshot(empty_request(Method::DELETE, &uri, &user_token(true)))
        .await
        .unwrap();
    assert_eq!(StatusCode::ACCEPTED, response.status());
    let policy = store
        .fetch_aegis_egress_policy(&host_id("source"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(previous, policy.active_via);
    assert_eq!(None, policy.desired_via);
    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &result_uri,
            &agent_token(Some("source")),
            &AegisEgressResult {
                revision: policy.revision,
                outcome: AegisEgressOutcome::Applied,
            },
        ))
        .await
        .unwrap();
    assert_eq!(StatusCode::OK, response.status());
    assert!(
        store
            .fetch_aegis_egress_policy(&host_id("source"))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn egress_revisions_are_not_reused_after_disable_and_reenable() {
    let store = egress_ready_store();
    let app = test_app(store);
    let uri = format!("/v2/aegis/egress/{}", host_id("source"));
    let result_uri = format!("{uri}/result");
    let request = AegisEgressEnableRequest {
        via: host_id("target-a"),
    };
    let pending: AegisEgressStatus = json_body(
        app.clone()
            .oneshot(json_request(Method::PUT, &uri, &user_token(true), &request))
            .await
            .unwrap(),
    )
    .await;
    let old_revision = pending.policy.unwrap().revision;
    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &result_uri,
            &agent_token(Some("source")),
            &AegisEgressResult {
                revision: old_revision,
                outcome: AegisEgressOutcome::Rejected,
            },
        ))
        .await
        .unwrap();
    assert_eq!(StatusCode::OK, response.status());
    let pending: AegisEgressStatus = json_body(
        app.clone()
            .oneshot(json_request(Method::PUT, &uri, &user_token(true), &request))
            .await
            .unwrap(),
    )
    .await;
    assert!(pending.policy.unwrap().revision > old_revision);
    let response = app
        .oneshot(json_request(
            Method::POST,
            &result_uri,
            &agent_token(Some("source")),
            &AegisEgressResult {
                revision: old_revision,
                outcome: AegisEgressOutcome::Applied,
            },
        ))
        .await
        .unwrap();
    assert_eq!(StatusCode::CONFLICT, response.status());
}

#[tokio::test]
async fn egress_policy_rejects_cycles_non_admins_and_unrelated_overlapping_mutations() {
    let store = egress_ready_store();
    store.egress.lock().expect("lock").policies.extend([
        (
            host_id("source"),
            AegisEgressPolicy {
                source_host_id: host_id("source"),
                revision: 1,
                active_via: Some(host_id("target-a")),
                desired_via: Some(host_id("target-a")),

                updated_unix: 1,
                updated_by_principal: "test".to_string(),
            },
        ),
        (
            host_id("target-a"),
            AegisEgressPolicy {
                source_host_id: host_id("target-a"),
                revision: 1,
                active_via: Some(host_id("target-b")),
                desired_via: Some(host_id("target-b")),

                updated_unix: 1,
                updated_by_principal: "test".to_string(),
            },
        ),
    ]);
    let app = test_app(store.clone());
    let request = AegisEgressEnableRequest {
        via: host_id("source"),
    };
    store.users.lock().unwrap().get_mut("user-1").unwrap().admin = false;
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/egress/{}", host_id("target-b")),
            &user_token(false),
            &request,
        ))
        .await
        .expect("non-admin request should be handled");
    assert_eq!(StatusCode::FORBIDDEN, response.status());
    store.users.lock().unwrap().get_mut("user-1").unwrap().admin = true;
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/egress/{}", host_id("target-b")),
            &user_token(true),
            &request,
        ))
        .await
        .expect("cycle request should be handled");
    assert_eq!(StatusCode::CONFLICT, response.status());

    let mut reconciling = store
        .fetch_aegis_egress_policy(&host_id("source"))
        .await
        .expect("policy lookup")
        .expect("seeded policy");
    reconciling.desired_via = Some(host_id("target-b"));
    store
        .egress
        .lock()
        .expect("lock")
        .policies
        .insert(host_id("source"), reconciling);
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/egress/{}", host_id("target-a")),
            &user_token(true),
            &AegisEgressEnableRequest {
                via: host_id("source"),
            },
        ))
        .await
        .expect("transient cycle request should be handled");
    assert_eq!(StatusCode::CONFLICT, response.status());
    let response = app
        .oneshot(empty_request(
            Method::DELETE,
            &format!("/v2/aegis/egress/{}", host_id("source")),
            &user_token(true),
        ))
        .await
        .expect("concurrent disable must not supersede a source operation");
    assert_eq!(StatusCode::CONFLICT, response.status());
    let disabling = store
        .fetch_aegis_egress_policy(&host_id("source"))
        .await
        .expect("policy lookup")
        .expect("disable transition");
    assert_eq!(Some(host_id("target-a")), disabling.active_via);
    assert_eq!(Some(host_id("target-b")), disabling.desired_via);
}

#[tokio::test]
async fn rejected_egress_operation_releases_only_its_own_reservation() {
    for previous in [None, Some(host_id("target-a"))] {
        let store = egress_ready_store();
        store.egress.lock().unwrap().policies.insert(
            host_id("source"),
            AegisEgressPolicy {
                source_host_id: host_id("source"),
                revision: 4,
                active_via: previous,
                desired_via: Some(host_id("target-b")),
                updated_unix: 1,
                updated_by_principal: "test".into(),
            },
        );
        let app = test_app(store.clone());
        let uri = format!("/v2/aegis/egress/{}/result", host_id("source"));
        let response = app
            .oneshot(json_request(
                Method::POST,
                &uri,
                &agent_token(Some("source")),
                &AegisEgressResult {
                    revision: 4,
                    outcome: AegisEgressOutcome::Rejected,
                },
            ))
            .await
            .unwrap();
        assert_eq!(StatusCode::OK, response.status());
        let status: AegisEgressStatus = json_body(response).await;
        assert_eq!(
            previous,
            status.policy.as_ref().and_then(|policy| policy.active_via)
        );
        assert!(
            status
                .policy
                .as_ref()
                .is_none_or(AegisEgressPolicy::is_steady)
        );
    }
}

#[tokio::test]
async fn egress_policy_writes_are_serialized_across_sources() {
    let store = egress_ready_store();
    let generation = store
        .read_aegis_egress_snapshot()
        .await
        .expect("snapshot should load")
        .generation;
    let source_policy = AegisEgressPolicy {
        source_host_id: host_id("source"),
        revision: generation + 1,
        active_via: None,
        desired_via: Some(host_id("target-a")),

        updated_unix: 1,
        updated_by_principal: "test".to_string(),
    };
    store
        .compare_and_set_aegis_egress_policy(
            &host_id("source"),
            generation,
            None,
            Some(&source_policy),
        )
        .await
        .expect("first policy write should succeed");

    let target_policy = AegisEgressPolicy {
        source_host_id: host_id("target-a"),
        desired_via: Some(host_id("target-b")),
        ..source_policy
    };
    assert!(matches!(
        store
            .compare_and_set_aegis_egress_policy(
                &host_id("target-a"),
                generation,
                None,
                Some(&target_policy),
            )
            .await,
        Err(AegisEgressWriteError::ConcurrentWrite { .. })
    ));
}

#[tokio::test]
async fn host_deletion_never_turns_a_dependent_egress_policy_direct() {
    let store = egress_ready_store();
    store.egress.lock().expect("lock").policies.insert(
        host_id("source"),
        AegisEgressPolicy {
            source_host_id: host_id("source"),
            revision: 3,
            active_via: Some(host_id("target-a")),
            desired_via: Some(host_id("target-a")),

            updated_unix: 1,
            updated_by_principal: "user-1".to_string(),
        },
    );
    let app = test_app(store.clone());
    let token = user_token(true);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v2/aegis/hosts/{}", host_id("target-a")))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::CONFLICT, response.status());
    assert!(
        store
            .hosts
            .lock()
            .expect("lock")
            .contains_key(&host_id("target-a"))
    );
    assert_eq!(
        Some(host_id("target-a")),
        store
            .egress
            .lock()
            .expect("lock")
            .policies
            .get(&host_id("source"))
            .and_then(|policy| policy.active_via)
    );

    store.egress.lock().expect("lock").policies.insert(
        host_id("source"),
        AegisEgressPolicy {
            source_host_id: host_id("source"),
            revision: 6,
            active_via: Some(host_id("target-b")),
            desired_via: Some(host_id("target-b")),

            updated_unix: 2,
            updated_by_principal: "agent:source".to_string(),
        },
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v2/aegis/hosts/{}", host_id("target-a")))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");
    assert_eq!(StatusCode::NO_CONTENT, response.status());
    let egress = store.egress.lock().expect("lock");
    let policies = &egress.policies;
    let policy = policies
        .get(&host_id("source"))
        .expect("source policy should remain");
    assert_eq!(Some(host_id("target-b")), policy.active_via);
    assert_eq!(6, policy.revision);
}

#[tokio::test]
async fn mac_hosts_cannot_be_tunnel_sources_or_gateways() {
    for alias in ["source", "target-a"] {
        let store = egress_ready_store();
        store
            .hosts
            .lock()
            .unwrap()
            .get_mut(&host_id(alias))
            .unwrap()
            .platform
            .operating_system = aegis_dto::platform::OperatingSystem::MacOs;
        let response = test_app(store.clone())
            .oneshot(json_request(
                Method::PUT,
                &format!("/v2/aegis/egress/{}", host_id("source")),
                &user_token(true),
                &AegisEgressEnableRequest {
                    via: host_id("target-a"),
                },
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(
            store
                .fetch_aegis_egress_policy(&host_id("source"))
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn mac_host_reports_reject_unsupported_enabled_features_before_writing() {
    for lockdown in [true, false] {
        let mut host = sample_host("alpha", 10);
        host.platform.operating_system = aegis_dto::platform::OperatingSystem::MacOs;
        let store = MemoryStore::with_hosts(vec![host]);
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let request = serde_json::json!({
            "messages": [], "principal_grants": [], "ssh_lockdown_enabled": lockdown,
            "agent": {"version": "1.2.3", "reported_unix": now, "health": {
                "boot_id": "00000000-0000-0000-0000-000000000001",
                "reconciled_since_boot": false, "applied_aliases": null
            }},
            "direct_gateway": {"observed_unix": now, "peers": if lockdown { vec![] } else {
                vec![serde_json::json!({"public_key": TEST_GATEWAY_WIREGUARD_KEY})]
            }}
        });
        let response = test_app(store.clone())
            .oneshot(json_request(
                Method::PUT,
                &format!("/v2/aegis/hosts/{}/report", host_id("alpha")),
                &agent_token(Some("alpha")),
                &request,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let host = store
            .fetch_aegis_host(&host_id("alpha"))
            .await
            .unwrap()
            .unwrap();
        assert!(host.agent.is_none());
        assert!(host.direct_gateway_report.is_none());
        assert!(host.ssh_lockdown_enabled.is_none());
    }
}

#[tokio::test]
async fn mac_hosts_cannot_publish_egress_identities() {
    let store = egress_ready_store();
    {
        let mut hosts = store.hosts.lock().unwrap();
        let host = hosts.get_mut(&host_id("source")).unwrap();
        host.platform.operating_system = aegis_dto::platform::OperatingSystem::MacOs;
        host.egress_public_key = None;
    }
    let response = test_app(store.clone())
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/hosts/{}/egress", host_id("source")),
            &agent_token(Some("source")),
            &aegis_dto::protocol::AegisEgressIdentityRequest {
                public_key: TEST_GATEWAY_WIREGUARD_KEY.into(),
            },
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        store
            .fetch_aegis_host(&host_id("source"))
            .await
            .unwrap()
            .unwrap()
            .egress_public_key
            .is_none()
    );
}

#[tokio::test]
async fn only_the_host_agent_can_publish_an_egress_identity() {
    let host = sample_host("source", 10);
    let store = MemoryStore::with_hosts(vec![host.clone()]);
    store
        .write_network_member(
            "aegis",
            &sample_member("source", AegisHostMode::Leaf, 10),
            &test_network_config(),
        )
        .expect("network member should seed");
    let app = test_app(store.clone());
    let body = aegis_dto::protocol::AegisEgressIdentityRequest {
        public_key: TEST_GATEWAY_WIREGUARD_KEY.to_string(),
    };
    let response = app
        .clone()
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/hosts/{}/egress", host_id("source")),
            &agent_token(Some("target-a")),
            &body,
        ))
        .await
        .expect("wrong agent request should be handled");
    assert_eq!(StatusCode::FORBIDDEN, response.status());
    let response = app
        .oneshot(json_request(
            Method::PUT,
            &format!("/v2/aegis/hosts/{}/egress", host_id("source")),
            &agent_token(Some("source")),
            &body,
        ))
        .await
        .expect("identity request should succeed");
    assert_eq!(StatusCode::NO_CONTENT, response.status());
    assert_eq!(
        Some(TEST_GATEWAY_WIREGUARD_KEY),
        store
            .fetch_aegis_host(&host_id("source"))
            .await
            .expect("host lookup")
            .and_then(|host| host.egress_public_key)
            .as_deref()
    );
}

#[test]
fn satellite_status_aggregates_presence_across_every_gateway() {
    let satellite = AegisSatelliteRecord {
        slug: "pocket-a".to_string(),
        credential_id: "0123456789abcdef0123456789abcdef".to_string(),
        owner_principal: "user-1".to_string(),
        wireguard: crate::aegis_store::AegisDirectWireGuardRecord {
            public_key: TEST_DIRECT_PEER_WIREGUARD_KEY.to_string(),
            ipv4: "10.77.1.2".to_string(),
            ipv6: "fd77::1:2".to_string(),
            endpoints: Vec::new(),
        },
        ssh_public_key: TEST_USER_PUBLIC_KEY.to_string(),
        created_unix: 1,
        created_by_principal: "user-1".to_string(),
        broker_uses: [(
            host_id("leaf-a"),
            AegisSatelliteBrokerUseRecord {
                used_unix: 40,
                gateway_host_id: host_id("hub-b"),
                target_host_id: host_id("leaf-a"),
            },
        )]
        .into_iter()
        .collect(),
    };
    let mut hub_a = sample_host("hub-a", 10);
    hub_a.direct_gateway_report = Some(AegisDirectGatewayReport {
        observed_unix: 60,
        peers: vec![AegisDirectPeerObservation {
            public_key: TEST_DIRECT_PEER_WIREGUARD_KEY.to_string(),
            latest_handshake_unix: Some(55),
        }],
    });
    let mut hub_b = sample_host("hub-b", 10);
    hub_b.direct_gateway_report = Some(AegisDirectGatewayReport {
        observed_unix: 61,
        peers: Vec::new(),
    });
    let hosts = [
        (host_id("hub-a"), hub_a),
        (host_id("hub-b"), hub_b),
        (host_id("leaf-a"), sample_host("leaf-a", 10)),
    ]
    .into_iter()
    .collect();
    let gateways = [host_id("hub-a"), host_id("hub-b")].into_iter().collect();

    let status = satellite_status(&satellite, &gateways, &hosts);

    assert!(status.gateways[&host_id("hub-a")].installed);
    assert_eq!(
        Some(55),
        status.gateways[&host_id("hub-a")].latest_handshake_unix
    );
    assert!(!status.gateways[&host_id("hub-b")].installed);
    assert_eq!(Some(61), status.gateways[&host_id("hub-b")].observed_unix);
    assert_eq!(
        Some(host_id("leaf-a")),
        status
            .last_broker_use
            .as_ref()
            .map(|broker_use| broker_use.target_host_id)
    );
}
