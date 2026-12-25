//! Each bit is an independent grant. A signed tenant request is still
//! required. Network access never implies access to the operator's keys.
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeSet, fmt, str::FromStr};

macro_rules! permissions {
    ($($name:ident=>$wire:literal),+ $(,)?)=>{
        #[derive(Copy,Clone,PartialEq,Eq,Ord,PartialOrd,Debug,Serialize,Deserialize)]
        pub enum Permission {
            $(#[serde(rename=$wire)] $name,)+
        }
        impl Permission{
            pub const ALL:&'static [Self]=&[$(Self::$name,)+];
            pub const fn name(self)->&'static str{
                match self {$(Self::$name=>$wire,)+}
            }
        }
    }
}
permissions! {
    Direct=>"direct",Derp=>"derp",
    Clearnet=>"clearnet",WideWireguard=>"peer-wireguard",I2p=>"i2p",
    Status=>"status",ListVaults=>"list-vaults",
    RegisterVault=>"register-vault",Challenge=>"challenge",
    AuthorizeSpend=>"authorize-spend",CancelToCold=>"cancel-to-cold",
    SubmitEvent=>"submit-event",CpfpBudget=>"cpfp-budget",
    Headers=>"headers",Blocks=>"blocks",FilterHeaders=>"filter-headers",
    Filters=>"filters",Proofs=>"utreexo-proofs",
    Checkpoint=>"checkpoint",Coins=>"coin-snapshot",
}
impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
impl FromStr for Permission {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.name() == s)
            .ok_or("Unknown peer permission")
    }
}

/// A complete replacement, never an incremental patch. Duplicate names,
/// wildcards, unsupported grants and unknown fields fail closed.
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize)]
#[serde(transparent)]
pub struct Grants(BTreeSet<Permission>);

impl Grants {
    pub fn new(values: impl IntoIterator<Item = Permission>) -> Result<Self, &'static str> {
        let mut set = BTreeSet::new();
        for p in values {
            if !set.insert(p) {
                return Err("Duplicate peer permission");
            }
        }
        Ok(Self(set))
    }
    pub fn has(&self, p: Permission) -> bool {
        self.0.contains(&p)
    }
    pub fn names(&self) -> String {
        self.0
            .iter()
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(", ")
    }
}
impl<'de> Deserialize<'de> for Grants {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Vec::<Permission>::deserialize(d)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}
impl FromStr for Grants {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "none" {
            return Ok(Self::default());
        }
        let names = s
            .split(',')
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(names)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: u64,
    pub grants: Grants,
}
impl Policy {
    pub fn replace(&self, expected: u64, grants: Grants) -> Option<Self> {
        Some(Self {
            revision: wallet_policy::next_grant_revision(self.revision, expected)?,
            grants,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permissions_are_independent_and_closed() {
        for p in Permission::ALL {
            let g: Grants = p.name().parse().unwrap();
            let wire = serde_json::to_vec(&g).unwrap();
            assert_eq!(serde_json::from_slice::<Grants>(&wire).unwrap(), g);
            for other in Permission::ALL {
                assert_eq!(g.has(*other), p == other)
            }
        }
        for bad in [
            "",
            ",",
            "*",
            "all",
            "admin",
            "home-network",
            "status,status",
            "Status",
            "blocks,",
            "none,blocks",
            "broadcast",
            "export-seed",
        ] {
            assert!(bad.parse::<Grants>().is_err())
        }
        for bad in [
            r#"["status","status"]"#,
            r#"["unknown"]"#,
            r#"["*"]"#,
            "0",
            "null",
        ] {
            assert!(serde_json::from_str::<Grants>(bad).is_err())
        }
        let current = Policy::default();
        let next = current
            .replace(0, "blocks,filters".parse().unwrap())
            .unwrap();
        assert_eq!(next.revision, 1);
        assert!(next.replace(0, Grants::default()).is_none());
        let none = next.replace(1, Grants::default()).unwrap();
        assert_eq!(none.revision, 2);
        assert!(Permission::ALL.iter().all(|p| !none.grants.has(*p)));
        assert!(
            Policy {
                revision: u64::MAX,
                ..Default::default()
            }
            .replace(u64::MAX, Grants::default())
            .is_none()
        );
    }
}
