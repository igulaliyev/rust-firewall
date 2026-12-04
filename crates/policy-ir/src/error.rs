//! Типизированные ошибки кросс-валидации `policy-ir` с машинными кодами спецификации.

use core::fmt;

/// Стабильный код ошибки валидации политики.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationCode {
    ErrSingleFactorForbidden,
    ErrSelfLockoutCidr,
    ErrInterfaceCycle,
    ErrInterfaceNotFound,
    ErrUntaggedTrunkHasL3OrZone,
    ErrMtuCascadeViolation,
    ErrVrfMgmtInvalidTable,
    ErrHaNodeAddressForbidden,
    ErrZoneNotFound,
    ErrIntraZoneAllowForbidden,
    ErrObjectNotFound,
    ErrObjectKindMismatch,
    ErrObjectOsiBoundary,
    ErrObjectDepthOrCycle,
    ErrObjectInUse,
    ErrEmptyNegation,
    ErrDnatNotFound,
    ErrDnatRouteMismatch,
    ErrDnatPoolOwnership,
    ErrSynproxyForbidden,
    ErrMgmtPortCollision,
    ErrDuplicateRuleId,
    ErrInvalidRuleSpec,
    ErrInvalidConfigVersion,
    ErrDuplicateObjectId,
    ErrInvalidSysctlTuning,
    ErrInvalidBackupConfig,
    ErrInvalidSshKey,
    // ---- Коды валидации P1 Enterprise ----
    ErrVlanDepthExceeded,
    ErrBondSlaveHasL3OrZone,
    ErrVrfTelemetryInvalid,
    ErrMirrorLoopOrForbidden,
    ErrInvalidMultiWanSpec,
    ErrPbrShadowedOrDisconnected,
    ErrBird2PolicyViolation,
    ErrQosBandwidthExceeded,
    ErrIpsConfigInvalid,
    ErrHaOrPostureConfigInvalid,
    // ---- Коды валидации P2 ----
    ErrBridgeConfigInvalid,
    ErrBridgeSlaveHasL3OrZone,
    ErrTenantVrfInvalid,
    ErrInterVrfLeakInvalid,
    ErrInvalidSpiffeId,
    ErrInvalidTagSelector,
    ErrEbpfConfigInvalid,
    ErrFlowSpecPolicyViolation,
}

impl ValidationCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ErrSingleFactorForbidden => "ERR_SINGLE_FACTOR_FORBIDDEN",
            Self::ErrSelfLockoutCidr => "ERR_SELF_LOCKOUT_CIDR",
            Self::ErrInterfaceCycle => "ERR_IFACE_CYCLE",
            Self::ErrInterfaceNotFound => "ERR_IFACE_NOT_FOUND",
            Self::ErrUntaggedTrunkHasL3OrZone => "ERR_UNTAGGED_TRUNK_L3_OR_ZONE",
            Self::ErrMtuCascadeViolation => "ERR_MTU_CASCADE",
            Self::ErrVrfMgmtInvalidTable => "ERR_VRF_MGMT_TABLE",
            Self::ErrHaNodeAddressForbidden => "ERR_HA_NODE_ADDR_FORBIDDEN",
            Self::ErrZoneNotFound => "ERR_ZONE_NOT_FOUND",
            Self::ErrIntraZoneAllowForbidden => "ERR_INTRA_ZONE_DENY_POLICY",
            Self::ErrObjectNotFound => "ERR_OBJECT_NOT_FOUND",
            Self::ErrObjectKindMismatch => "ERR_OBJECT_KIND_MISMATCH",
            Self::ErrObjectOsiBoundary => "ERR_OBJECT_OSI_BOUNDARY",
            Self::ErrObjectDepthOrCycle => "ERR_OBJECT_DAG_DEPTH_OR_CYCLE",
            Self::ErrObjectInUse => "ERR_OBJECT_IN_USE",
            Self::ErrEmptyNegation => "ERR_EMPTY_NEGATION",
            Self::ErrDnatNotFound => "ERR_DNAT_NOT_FOUND",
            Self::ErrDnatRouteMismatch => "ERR_DNAT_ROUTE_MISMATCH",
            Self::ErrDnatPoolOwnership => "ERR_DNAT_POOL_OWNERSHIP",
            Self::ErrSynproxyForbidden => "ERR_SYNPROXY_FORBIDDEN",
            Self::ErrMgmtPortCollision => "ERR_MGMT_PORT_COLLISION",
            Self::ErrDuplicateRuleId => "ERR_DUPLICATE_RULE_ID",
            Self::ErrInvalidRuleSpec => "ERR_INVALID_RULE_SPEC",
            Self::ErrInvalidConfigVersion => "ERR_INVALID_CONFIG_VERSION",
            Self::ErrDuplicateObjectId => "ERR_DUPLICATE_OBJECT_ID",
            Self::ErrInvalidSysctlTuning => "ERR_INVALID_SYSCTL_TUNING",
            Self::ErrInvalidBackupConfig => "ERR_INVALID_BACKUP_CONFIG",
            Self::ErrInvalidSshKey => "ERR_INVALID_SSH_KEY",
            Self::ErrVlanDepthExceeded => "ERR_VLAN_DEPTH_EXCEEDED",
            Self::ErrBondSlaveHasL3OrZone => "ERR_BOND_SLAVE_L3_OR_ZONE",
            Self::ErrVrfTelemetryInvalid => "ERR_VRF_TELEMETRY_INVALID",
            Self::ErrMirrorLoopOrForbidden => "ERR_MIRROR_LOOP_OR_FORBIDDEN",
            Self::ErrInvalidMultiWanSpec => "ERR_INVALID_MULTI_WAN_SPEC",
            Self::ErrPbrShadowedOrDisconnected => "ERR_PBR_SHADOWED_OR_DISCONNECTED",
            Self::ErrBird2PolicyViolation => "ERR_BIRD2_POLICY_VIOLATION",
            Self::ErrQosBandwidthExceeded => "ERR_QOS_BANDWIDTH_EXCEEDED",
            Self::ErrIpsConfigInvalid => "ERR_IPS_CONFIG_INVALID",
            Self::ErrHaOrPostureConfigInvalid => "ERR_HA_OR_POSTURE_CONFIG_INVALID",
            Self::ErrBridgeConfigInvalid => "ERR_BRIDGE_CONFIG_INVALID",
            Self::ErrBridgeSlaveHasL3OrZone => "ERR_BRIDGE_SLAVE_L3_OR_ZONE",
            Self::ErrTenantVrfInvalid => "ERR_TENANT_VRF_INVALID",
            Self::ErrInterVrfLeakInvalid => "ERR_INTER_VRF_LEAK_INVALID",
            Self::ErrInvalidSpiffeId => "ERR_INVALID_SPIFFE_ID",
            Self::ErrInvalidTagSelector => "ERR_INVALID_TAG_SELECTOR",
            Self::ErrEbpfConfigInvalid => "ERR_EBPF_CONFIG_INVALID",
            Self::ErrFlowSpecPolicyViolation => "ERR_FLOWSPEC_POLICY_VIOLATION",
        }
    }
}

/// Детализированная ошибка валидации политики.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub code: ValidationCode,
    pub path: String,
    pub message: String,
}

impl ValidationError {
    #[must_use]
    pub fn new(code: ValidationCode, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] ({}) {}",
            self.code.as_str(),
            self.path,
            self.message
        )
    }
}

impl std::error::Error for ValidationError {}
