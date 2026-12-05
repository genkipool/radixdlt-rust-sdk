//! The entity type: the first byte of every Radix address, which says what the address names
//! (an account, a resource, a package…) and therefore which human-readable prefix it carries.
//!
//! The values are the public ledger format (they appear in every address ever encoded); the
//! table is checked byte for byte against the official encoder by the conformance crate.

/// What an address names, as its first byte encodes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum EntityType {
    /// A blueprint package (`package_…`).
    GlobalPackage = 0x0d,
    /// The consensus manager (`consensusmanager_…`).
    GlobalConsensusManager = 0x86,
    /// A validator (`validator_…`).
    GlobalValidator = 0x83,
    /// The transaction tracker (`transactiontracker_…`).
    GlobalTransactionTracker = 0x82,
    /// A generic global component (`component_…`).
    GlobalGenericComponent = 0xc0,
    /// An allocated account (`account_…`).
    GlobalAccount = 0xc1,
    /// An allocated identity (`identity_…`).
    GlobalIdentity = 0xc2,
    /// An access controller (`accesscontroller_…`).
    GlobalAccessController = 0xc3,
    /// A one-resource pool (`pool_…`).
    GlobalOneResourcePool = 0xc4,
    /// A two-resource pool (`pool_…`).
    GlobalTwoResourcePool = 0xc5,
    /// A multi-resource pool (`pool_…`).
    GlobalMultiResourcePool = 0xc6,
    /// An account locker (`locker_…`).
    GlobalAccountLocker = 0x68,
    /// The account a Secp256k1 key controls before it exists on ledger (`account_…`).
    GlobalPreallocatedSecp256k1Account = 0xd1,
    /// The identity a Secp256k1 key controls before it exists on ledger (`identity_…`).
    GlobalPreallocatedSecp256k1Identity = 0xd2,
    /// The account an Ed25519 key controls before it exists on ledger (`account_…`).
    GlobalPreallocatedEd25519Account = 0x51,
    /// The identity an Ed25519 key controls before it exists on ledger (`identity_…`).
    GlobalPreallocatedEd25519Identity = 0x52,
    /// A fungible resource (`resource_…`).
    GlobalFungibleResourceManager = 0x5d,
    /// A fungible vault (`internal_vault_…`).
    InternalFungibleVault = 0x58,
    /// A non-fungible resource (`resource_…`).
    GlobalNonFungibleResourceManager = 0x9a,
    /// A non-fungible vault (`internal_vault_…`).
    InternalNonFungibleVault = 0x98,
    /// An internal generic component (`internal_component_…`).
    InternalGenericComponent = 0xf8,
    /// A key-value store (`internal_keyvaluestore_…`).
    InternalKeyValueStore = 0xb0,
}

impl EntityType {
    /// Every entity type, for lookups by byte.
    const ALL: [EntityType; 22] = [
        Self::GlobalPackage,
        Self::GlobalConsensusManager,
        Self::GlobalValidator,
        Self::GlobalTransactionTracker,
        Self::GlobalGenericComponent,
        Self::GlobalAccount,
        Self::GlobalIdentity,
        Self::GlobalAccessController,
        Self::GlobalOneResourcePool,
        Self::GlobalTwoResourcePool,
        Self::GlobalMultiResourcePool,
        Self::GlobalAccountLocker,
        Self::GlobalPreallocatedSecp256k1Account,
        Self::GlobalPreallocatedSecp256k1Identity,
        Self::GlobalPreallocatedEd25519Account,
        Self::GlobalPreallocatedEd25519Identity,
        Self::GlobalFungibleResourceManager,
        Self::InternalFungibleVault,
        Self::GlobalNonFungibleResourceManager,
        Self::InternalNonFungibleVault,
        Self::InternalGenericComponent,
        Self::InternalKeyValueStore,
    ];

    /// The entity type a leading address byte stands for, or `None` for a byte no entity uses.
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.byte() == byte)
    }

    /// The byte this entity type is encoded as.
    #[must_use]
    pub fn byte(self) -> u8 {
        self as u8
    }

    /// The kind of address it is: what its human-readable prefix says.
    #[must_use]
    pub fn kind(self) -> AddressKind {
        match self {
            Self::GlobalPackage => AddressKind::Package,
            Self::GlobalFungibleResourceManager | Self::GlobalNonFungibleResourceManager => {
                AddressKind::Resource
            }
            Self::GlobalConsensusManager => AddressKind::ConsensusManager,
            Self::GlobalValidator => AddressKind::Validator,
            Self::GlobalTransactionTracker => AddressKind::TransactionTracker,
            Self::GlobalGenericComponent => AddressKind::Component,
            Self::GlobalAccount
            | Self::GlobalPreallocatedSecp256k1Account
            | Self::GlobalPreallocatedEd25519Account => AddressKind::Account,
            Self::GlobalIdentity
            | Self::GlobalPreallocatedSecp256k1Identity
            | Self::GlobalPreallocatedEd25519Identity => AddressKind::Identity,
            Self::GlobalAccessController => AddressKind::AccessController,
            Self::GlobalOneResourcePool | Self::GlobalTwoResourcePool | Self::GlobalMultiResourcePool => {
                AddressKind::Pool
            }
            Self::GlobalAccountLocker => AddressKind::Locker,
            Self::InternalFungibleVault | Self::InternalNonFungibleVault => AddressKind::InternalVault,
            Self::InternalGenericComponent => AddressKind::InternalComponent,
            Self::InternalKeyValueStore => AddressKind::InternalKeyValueStore,
        }
    }
}

/// The kind of thing an address names, as its human-readable prefix spells it. Several entity
/// types share one kind: an allocated account and a key's preallocated one are both `account_…`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AddressKind {
    /// `package_…`
    Package,
    /// `resource_…`
    Resource,
    /// `component_…`
    Component,
    /// `account_…`
    Account,
    /// `identity_…`
    Identity,
    /// `consensusmanager_…`
    ConsensusManager,
    /// `validator_…`
    Validator,
    /// `accesscontroller_…`
    AccessController,
    /// `pool_…`
    Pool,
    /// `locker_…`
    Locker,
    /// `transactiontracker_…`
    TransactionTracker,
    /// `internal_vault_…`
    InternalVault,
    /// `internal_component_…`
    InternalComponent,
    /// `internal_keyvaluestore_…`
    InternalKeyValueStore,
}

impl AddressKind {
    /// The human-readable prefix, before the network suffix.
    #[must_use]
    pub fn hrp_prefix(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Resource => "resource",
            Self::Component => "component",
            Self::Account => "account",
            Self::Identity => "identity",
            Self::ConsensusManager => "consensusmanager",
            Self::Validator => "validator",
            Self::AccessController => "accesscontroller",
            Self::Pool => "pool",
            Self::Locker => "locker",
            Self::TransactionTracker => "transactiontracker",
            Self::InternalVault => "internal_vault",
            Self::InternalComponent => "internal_component",
            Self::InternalKeyValueStore => "internal_keyvaluestore",
        }
    }
}
