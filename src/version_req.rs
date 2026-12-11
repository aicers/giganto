//! The version requirements Giganto checks data directories, peers and
//! clients against.

/// Expands a literal lower bound and the crate-derived exclusive upper bound.
macro_rules! version_req {
    ($lower:literal) => {
        concat!(">=", $lower, ",<", env!("GIGANTO_NEXT_MINOR_VERSION"))
    };
}

pub(crate) use version_req;

#[cfg(test)]
mod tests {
    use semver::{Op, Version, VersionReq};

    use crate::comm::{
        ingest::INGEST_VERSION_REQ, peer::PEER_VERSION_REQ, publish::PUBLISH_VERSION_REQ,
    };
    use crate::storage::COMPATIBLE_VERSION_REQ;

    #[test]
    fn bounds_pin_the_first_customer_release() {
        let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        for (name, req) in [
            ("COMPATIBLE_VERSION_REQ", COMPATIBLE_VERSION_REQ),
            ("PEER_VERSION_REQ", PEER_VERSION_REQ),
            ("INGEST_VERSION_REQ", INGEST_VERSION_REQ),
            ("PUBLISH_VERSION_REQ", PUBLISH_VERSION_REQ),
        ] {
            let parsed = VersionReq::parse(req).unwrap();
            let lower = parsed
                .comparators
                .first()
                .expect("each requirement has a lower comparator");
            assert_eq!(lower.op, Op::GreaterEq, "{name}: {req}");
            assert_eq!(lower.major, 0, "{name}: {req}");
            assert_eq!(lower.minor, Some(39), "{name}: {req}");
            assert_eq!(lower.patch, Some(0), "{name}: {req}");
            assert!(lower.pre.is_empty(), "{name}: {req}");
            assert_eq!(
                req,
                format!(">=0.39.0,<{}.{}.0", current.major, current.minor + 1),
                "{name}: {req}"
            );
            assert!(parsed.matches(&Version::new(0, 39, 0)), "{name}: {req}");
            let next_minor = Version::new(current.major, current.minor + 1, 0);
            assert!(!parsed.matches(&next_minor), "{name}: {req}");
        }
    }
}
