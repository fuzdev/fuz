//! The registry fuzi reads metadata from: npm's public registry, checked
//! against the resolved-URL policy before anything is built on it.

use crate::classify::{RefuseReason, resolved_refusal};
use crate::semver::NpmVersion;

use super::name::PackageName;

/// npm's public registry — the one fuzi reads.
pub const DEFAULT_REGISTRY: &str = "https://registry.npmjs.org/";

/// A registry base URL that passed the policy: `https`, a public host (the
/// same check as a lockfile's `resolved`), no credentials, query, or
/// fragment, and a path ending in `/` so a name appends to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    base: url::Url,
}

impl Registry {
    /// npm's public registry ([`DEFAULT_REGISTRY`]).
    ///
    /// # Panics
    ///
    /// Never: the constant passes the policy, which a unit test pins.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a constant; `the_default_registry_passes_the_policy` pins it"
    )]
    pub fn npmjs() -> Self {
        Self::parse(DEFAULT_REGISTRY).expect("the default registry passes the policy")
    }

    /// Check `raw` against the policy. Not a public knob: fuzi reads one
    /// registry, and this is how its base is held to the same rule a
    /// tarball URL is.
    pub(crate) fn parse(raw: &str) -> Result<Self, RefuseReason> {
        if let Some(refusal) = resolved_refusal(raw) {
            return Err(refusal);
        }
        let base = url::Url::parse(raw).map_err(|_| RefuseReason::FileDep(raw.to_string()))?;
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.path().ends_with('/')
        {
            return Err(RefuseReason::BlockedResolvedHost(format!(
                "{raw}: a registry base is a bare https URL ending in `/`"
            )));
        }
        Ok(Self { base })
    }

    /// A registry at `raw` with no policy check — the loopback test servers
    /// speak plain `http` on `127.0.0.1`, which the policy refuses.
    #[cfg(test)]
    pub(crate) fn unchecked_for_tests(raw: &str) -> Self {
        Self {
            base: url::Url::parse(raw).unwrap(),
        }
    }

    /// The metadata URL for `name`: the base, then the name with its scope's
    /// `/` written `%2f`.
    #[must_use]
    pub fn packument_url(&self, name: &PackageName) -> String {
        format!("{}{}", self.base, name.registry_path())
    }

    /// The URL of `name@version`'s own document: the packument URL, `/`,
    /// and the version, spelled canonically (a parsed version holds only
    /// digits, letters, `.`, `-`, and `+`). The scope's `/` stays `%2f` as in
    /// [`Registry::packument_url`]; that the registry serves a scoped
    /// package's per-version document at that form is not yet checked
    /// against the live registry.
    #[must_use]
    pub fn version_url(&self, name: &PackageName, version: &NpmVersion) -> String {
        format!("{}/{version}", self.packument_url(name))
    }

    /// This registry's directory name in the metadata cache: the host, and
    /// `-<port>` when the URL names one.
    #[must_use]
    pub fn cache_dir_name(&self) -> String {
        let host = self.base.host_str().unwrap_or_default();
        self.base
            .port()
            .map_or_else(|| host.to_string(), |port| format!("{host}-{port}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_registry_passes_the_policy() {
        let registry = Registry::parse(DEFAULT_REGISTRY).unwrap();
        assert_eq!(registry, Registry::npmjs());
        assert_eq!(registry.cache_dir_name(), "registry.npmjs.org");
    }

    #[test]
    fn packument_urls() {
        let registry = Registry::npmjs();
        let url = |raw| registry.packument_url(&PackageName::parse(raw).unwrap());
        assert_eq!(url("svelte"), "https://registry.npmjs.org/svelte");
        assert_eq!(
            url("@sveltejs/kit"),
            "https://registry.npmjs.org/@sveltejs%2fkit"
        );
        assert_eq!(url("JSONStream"), "https://registry.npmjs.org/JSONStream");
        let prefixed = Registry::parse("https://npm.example.com/npm/").unwrap();
        assert_eq!(
            prefixed.packument_url(&PackageName::parse("@a/b").unwrap()),
            "https://npm.example.com/npm/@a%2fb"
        );
        assert_eq!(
            registry.version_url(
                &PackageName::parse("@a/b").unwrap(),
                &NpmVersion::parse("1.0.0-rc.1").unwrap()
            ),
            "https://registry.npmjs.org/@a%2fb/1.0.0-rc.1"
        );
        let ported = Registry::parse("https://npm.example.com:8443/").unwrap();
        assert_eq!(ported.cache_dir_name(), "npm.example.com-8443");
    }

    #[test]
    fn the_policy_refuses_a_registry_base() {
        for (raw, code) in [
            ("http://registry.npmjs.org/", "non_https_resolved"),
            ("https://127.0.0.1/", "blocked_resolved_host"),
            ("https://169.254.169.254/", "blocked_resolved_host"),
            ("https://localhost/", "blocked_resolved_host"),
            ("https://registry/", "blocked_resolved_host"),
            ("https://npm.corp.internal/", "blocked_resolved_host"),
            ("https://[::1]/", "blocked_resolved_host"),
            (
                "https://user:pw@registry.npmjs.org/",
                "blocked_resolved_host",
            ),
            ("https://registry.npmjs.org/?x=1", "blocked_resolved_host"),
            ("https://registry.npmjs.org/npm", "blocked_resolved_host"),
            ("file:/srv/npm/", "file_dep"),
            ("not a url", "file_dep"),
        ] {
            assert_eq!(Registry::parse(raw).unwrap_err().code(), code, "{raw}");
        }
    }
}
