//! The version requirements Giganto checks data directories, peers and
//! clients against.

/// Expands to a version requirement whose lower bound is `MAJOR.MINOR.0` of
/// the crate's own version, or the release given, and whose exclusive upper
/// bound is `MAJOR.(MINOR+1).0` of the crate's own version.
///
/// At 0.38.x, `version_req!()` expands to `">=0.38.0,<0.39.0"` and
/// `version_req!("0.36.0")` to `">=0.36.0,<0.39.0"`.
macro_rules! version_req {
    ($lower:literal) => {
        concat!(">=", $lower, ",<", env!("GIGANTO_NEXT_MINOR_VERSION"))
    };
    () => {
        concat!(
            ">=",
            env!("CARGO_PKG_VERSION_MAJOR"),
            ".",
            env!("CARGO_PKG_VERSION_MINOR"),
            ".0,<",
            env!("GIGANTO_NEXT_MINOR_VERSION")
        )
    };
}

pub(crate) use version_req;

/// Returns the first release of the minor release before the crate's own.
///
/// At 0.38.x this is 0.37.0. At `MAJOR.0.x` it is `(MAJOR-1).0.0`, which is
/// still earlier than every release of the current minor.
#[cfg(test)]
pub(crate) fn previous_minor_version() -> semver::Version {
    let current = semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("valid crate version");
    previous_minor_of(&current)
}

/// Returns the first release of the minor release before `version`.
#[cfg(test)]
fn previous_minor_of(version: &semver::Version) -> semver::Version {
    match version.minor.checked_sub(1) {
        Some(minor) => semver::Version::new(version.major, minor, 0),
        None => semver::Version::new(version.major - 1, 0, 0),
    }
}

#[cfg(test)]
mod tests {
    use semver::{Op, Version, VersionReq};

    use super::previous_minor_of;
    use crate::comm::{
        ingest::INGEST_VERSION_REQ, peer::PEER_VERSION_REQ, publish::PUBLISH_VERSION_REQ,
    };
    use crate::storage::COMPATIBLE_VERSION_REQ;

    #[test]
    fn previous_minor_steps_back_one_minor_release() {
        assert_eq!(
            previous_minor_of(&Version::new(0, 38, 2)),
            Version::new(0, 37, 0)
        );
        assert_eq!(
            previous_minor_of(&Version::new(1, 0, 3)),
            Version::new(0, 0, 0)
        );
    }

    /// The nodes of a cluster, sensors and publish clients run one minor
    /// release. Data directories of 0.42 stay accepted by the releases after it.
    #[test]
    fn bounds_start_at_their_oldest_accepted_release() {
        let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        let own_minor = Version::new(current.major, current.minor, 0);
        let kept = Version::new(0, 42, 0);
        for (name, req, oldest) in [
            ("PEER_VERSION_REQ", PEER_VERSION_REQ, &own_minor),
            ("COMPATIBLE_VERSION_REQ", COMPATIBLE_VERSION_REQ, &kept),
            ("INGEST_VERSION_REQ", INGEST_VERSION_REQ, &own_minor),
            ("PUBLISH_VERSION_REQ", PUBLISH_VERSION_REQ, &own_minor),
        ] {
            let parsed = VersionReq::parse(req).unwrap();
            let lower = parsed
                .comparators
                .first()
                .expect("each requirement has a lower comparator");
            assert_eq!(lower.op, Op::GreaterEq, "{name}: {req}");
            assert_eq!(lower.major, oldest.major, "{name}: {req}");
            assert_eq!(lower.minor, Some(oldest.minor), "{name}: {req}");
            assert_eq!(lower.patch, Some(oldest.patch), "{name}: {req}");
            assert!(lower.pre.is_empty(), "{name}: {req}");
            assert_eq!(
                req,
                format!(">={oldest},<{}.{}.0", current.major, current.minor + 1),
                "{name}: {req}"
            );
            let next_minor = Version::new(current.major, current.minor + 1, 0);
            assert!(parsed.matches(oldest), "{name}: {req}");
            assert!(parsed.matches(&current), "{name}: {req}");
            assert!(!parsed.matches(&next_minor), "{name}: {req}");
        }
    }
}
