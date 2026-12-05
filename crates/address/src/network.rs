//! Radix networks: the id carried in transactions and the suffix every address's
//! human-readable part ends with (`account_rdx1…` on mainnet, `account_tdx_2_1…` on Stokenet).

/// A Radix network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Network {
    /// The network id (1 = mainnet, 2 = Stokenet).
    pub id: u8,
    /// Its name.
    pub logical_name: &'static str,
    /// What every address on it ends its human-readable part with.
    pub hrp_suffix: &'static str,
}

impl Network {
    /// The public network.
    pub const MAINNET: Network = Network {
        id: 0x01,
        logical_name: "mainnet",
        hrp_suffix: "rdx",
    };
    /// The public test network.
    pub const STOKENET: Network = Network {
        id: 0x02,
        logical_name: "stokenet",
        hrp_suffix: "tdx_2_",
    };
    /// A test network of the Radix team.
    pub const ADAPANET: Network = Network {
        id: 0x0a,
        logical_name: "adapanet",
        hrp_suffix: "tdx_a_",
    };
    /// A test network of the Radix team.
    pub const NEBUNET: Network = Network {
        id: 0x0b,
        logical_name: "nebunet",
        hrp_suffix: "tdx_b_",
    };
    /// A test network of the Radix team.
    pub const KISHARNET: Network = Network {
        id: 0x0c,
        logical_name: "kisharnet",
        hrp_suffix: "tdx_c_",
    };
    /// A test network of the Radix team.
    pub const ANSHARNET: Network = Network {
        id: 0x0d,
        logical_name: "ansharnet",
        hrp_suffix: "tdx_d_",
    };
    /// A test network of the Radix team.
    pub const ZABANET: Network = Network {
        id: 0x0e,
        logical_name: "zabanet",
        hrp_suffix: "tdx_e_",
    };
    /// A node run locally.
    pub const LOCALNET: Network = Network {
        id: 0xf0,
        logical_name: "localnet",
        hrp_suffix: "loc",
    };
    /// The Scrypto simulator.
    pub const SIMULATOR: Network = Network {
        id: 0xf2,
        logical_name: "simulator",
        hrp_suffix: "sim",
    };

    /// Every network this crate knows.
    pub const ALL: [Network; 9] = [
        Self::MAINNET,
        Self::STOKENET,
        Self::ADAPANET,
        Self::NEBUNET,
        Self::KISHARNET,
        Self::ANSHARNET,
        Self::ZABANET,
        Self::LOCALNET,
        Self::SIMULATOR,
    ];

    /// The known network with this id, test networks included. `None` for any other id: falling
    /// back to a default would derive an address on a ledger the caller never named.
    #[must_use]
    pub fn from_id(id: u8) -> Option<Network> {
        Self::ALL.into_iter().find(|n| n.id == id)
    }

    /// The human-readable part of an address with this prefix on this network.
    pub(crate) fn hrp(&self, prefix: &str) -> String {
        format!("{prefix}_{}", self.hrp_suffix)
    }
}
