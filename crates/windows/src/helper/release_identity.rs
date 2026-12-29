//! Compile-reviewed exact signed helper artifact SHA-256. The release pipeline
//! must provide a reviewed signed artifact first and then compile the desktop
//! against its digest; there is no runtime setter, environment or dev fallback.
//! No approved release exists in this source revision.
pub(super) const APPROVED_HELPER_SHA256: Option<[u8; 32]> = None;

// Reviewed high binary/source qualification is distinct from the artifact hash
// compiled into the desktop (a binary cannot contain its own final signed hash).
// A future release must qualify the exact build and protected cross-logon image
// resolution/loader dependency strategy. These are deliberately unavailable;
// there are no runtime, environment, CLI, preference or dev overrides.
pub(super) const HIGH_CAPABILITY_BUILD_REVIEWED: bool = false;
pub(super) const CROSS_LOGON_LAUNCH_QUALIFIED: bool = false;

fn qualification(build_reviewed: bool, launch_qualified: bool) -> Result<(), super::HelperError> {
    if !build_reviewed {
        return Err(super::HelperError::SigningIdentityUnavailable);
    }
    if !launch_qualified {
        return Err(super::HelperError::LaunchQualificationUnavailable);
    }
    Ok(())
}
pub(super) fn require_high_qualification() -> Result<(), super::HelperError> {
    qualification(HIGH_CAPABILITY_BUILD_REVIEWED, CROSS_LOGON_LAUNCH_QUALIFIED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::HelperError;
    #[test]
    fn protected_capability_requires_both_independent_review_gates() {
        assert_eq!(
            qualification(false, false),
            Err(HelperError::SigningIdentityUnavailable)
        );
        assert_eq!(
            qualification(false, true),
            Err(HelperError::SigningIdentityUnavailable)
        );
        assert_eq!(
            qualification(true, false),
            Err(HelperError::LaunchQualificationUnavailable)
        );
        assert_eq!(qualification(true, true), Ok(()));
        // Current unqualified source must fail before any native calls; a later
        // genuinely reviewed release need not change this synthetic fixture.
        if !HIGH_CAPABILITY_BUILD_REVIEWED || !CROSS_LOGON_LAUNCH_QUALIFIED {
            assert!(require_high_qualification().is_err());
        }
    }
}
