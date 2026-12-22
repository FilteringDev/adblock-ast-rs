use std::borrow::Cow;

use super::{
    CompatibilityMetadata, CompatibilityRecord, CompatibilityRow, ModifierData, Platform,
    PlatformData, PlatformMask, PlatformMatch, PlatformQuery, PlatformQueryError, PlatformRegistry,
    RedirectData, ScriptletData, SpecificPlatform, generated,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NameNormalizer {
    Modifier,
    Redirect,
    Plain,
}

/// A query facade over generated modifier, redirect, or scriptlet rows.
#[derive(Copy, Clone, Debug)]
pub struct CompatibilityTable<T: 'static> {
    rows: &'static [CompatibilityRow<T>],
    normalizer: NameNormalizer,
}

impl<T: CompatibilityRecord + 'static> CompatibilityTable<T> {
    /// Returns whether a normalized name or alias exists on any platform.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.exists_any(name)
    }

    /// Gets generated compatibility data for one concrete built-in platform.
    ///
    /// Custom platforms must first be resolved through
    /// [`PlatformRegistry::specific_platform`] or queried with [`Self::query`].
    #[must_use]
    pub fn get(&self, name: &str, platform: &Platform) -> Option<&T> {
        self.single(name, platform.specific()?)
    }

    /// Returns whether the feature is present on one concrete platform.
    #[must_use]
    pub fn supports(&self, name: &str, platform: &Platform) -> bool {
        self.get(name, platform).is_some()
    }

    /// Returns the first generated match for a concrete or grouped registry
    /// query in deterministic platform order.
    ///
    /// # Errors
    ///
    /// Returns a platform query error for an unresolved custom query.
    pub fn query(
        &self,
        name: &str,
        query: impl Into<PlatformQuery>,
        registry: &PlatformRegistry,
    ) -> Result<Option<&T>, PlatformQueryError> {
        Ok(self.query_all(name, query, registry)?.into_iter().next())
    }

    /// Returns every concrete generated match for a registry query.
    ///
    /// Duplicate generated variants shared by multiple platform paths are
    /// returned once, matching v5 `queryAll` semantics.
    ///
    /// # Errors
    ///
    /// Returns a platform query error for an unresolved custom query.
    pub fn query_all(
        &self,
        name: &str,
        query: impl Into<PlatformQuery>,
        registry: &PlatformRegistry,
    ) -> Result<Vec<&T>, PlatformQueryError> {
        let mut matches = Vec::new();
        for platform in registry.concrete_platforms(query)? {
            let specific = registry.specific_platform(platform)?;
            let Some(data) = self.single(name, specific) else {
                continue;
            };
            if matches
                .iter()
                .all(|existing: &&T| !std::ptr::eq(*existing, data))
            {
                matches.push(data);
            }
        }
        Ok(matches)
    }

    /// Returns whether a normalized name or alias exists on any platform.
    #[must_use]
    pub fn exists_any(&self, name: &str) -> bool {
        let normalized = self.normalize(name);
        self.find_row(normalized.as_ref()).is_some() || T::consumer_exists(normalized.as_ref())
    }

    /// Returns whether a name exists on at least one platform in `platforms`.
    #[must_use]
    pub fn exists(&self, name: &str, platforms: PlatformMask) -> bool {
        let Some(row) = self.find_row(name) else {
            return false;
        };
        let normalized = self.normalize(name);
        row.entries.iter().any(|entry| {
            entry.platforms.overlaps(platforms)
                && metadata_matches(entry.data.metadata(), normalized.as_ref())
        })
    }

    /// Returns whether a name or alias exists for the specified platform mask.
    ///
    /// This is an explicit-vocabulary alias of [`Self::exists`].
    #[must_use]
    pub fn exists_for_platform(&self, name: &str, platforms: PlatformMask) -> bool {
        self.exists(name, platforms)
    }

    /// Exact lookup by a concrete platform and canonical name or alias.
    #[must_use]
    pub fn single(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        if T::uses_consumer_catalog(platform) {
            return T::consumer_single(self.normalize(name).as_ref(), platform);
        }
        let legacy_base = platform.legacy_base();
        self.multiple(name, platform.mask())
            .into_iter()
            .find(|matched| matched.platform == legacy_base)
            .map(|matched| matched.data)
    }

    /// Alias for [`Self::single`] matching the AGTree API vocabulary.
    #[must_use]
    pub fn get_single(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        self.single(name, platform)
    }

    /// Returns every matching specific-platform variant in deterministic order.
    #[must_use]
    pub fn multiple(&self, name: &str, platforms: PlatformMask) -> Vec<PlatformMatch<'static, T>> {
        let Some(row) = self.find_row(name) else {
            return Vec::new();
        };
        row.entries
            .iter()
            .filter(|entry| entry.platforms.overlaps(platforms))
            .flat_map(|entry| {
                entry
                    .platforms
                    .specific_platforms()
                    .filter(move |platform| platforms.contains(platform.mask()))
                    .map(move |platform| PlatformMatch {
                        platform,
                        data: &entry.data,
                    })
            })
            .collect()
    }

    /// Alias for [`Self::multiple`] matching the AGTree API vocabulary.
    #[must_use]
    pub fn get_multiple(
        &self,
        name: &str,
        platforms: PlatformMask,
    ) -> Vec<PlatformMatch<'static, T>> {
        self.multiple(name, platforms)
    }

    /// Returns the first matching variant in platform-bit order.
    #[must_use]
    pub fn first(&self, name: &str, platforms: PlatformMask) -> Option<&T> {
        self.multiple(name, platforms)
            .into_iter()
            .next()
            .map(|matched| matched.data)
    }

    /// Alias for [`Self::first`] matching the AGTree API vocabulary.
    #[must_use]
    pub fn get_first(&self, name: &str, platforms: PlatformMask) -> Option<&T> {
        self.first(name, platforms)
    }

    /// Returns the complete global logical row selected by canonical name or alias.
    ///
    /// This does not resolve a runtime platform. Use [`Self::row_for_platform`]
    /// or [`Self::single`] when a concrete consumer identity is known.
    #[must_use]
    pub fn row(&self, name: &str) -> Option<&CompatibilityRow<T>> {
        self.find_row(name)
    }

    /// Resolves one exact platform-specific compatibility data row.
    ///
    /// Consumer-specific catalogs are checked before legacy generated masks, so
    /// runtime targets never inherit an unrelated UBO/ABP union.
    #[must_use]
    pub fn row_for_platform(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        self.single(name, platform)
    }

    /// Returns every exact record admitted for one concrete consumer.
    ///
    /// For legacy catalog platforms this is the generated row data matching
    /// the platform mask. Consumer-specific platforms use their exact resource
    /// catalog and never inherit a legacy base union.
    #[must_use]
    pub fn all_for_platform(&self, platform: SpecificPlatform) -> Vec<&T> {
        if T::uses_consumer_catalog(platform) {
            let mut matches: Vec<&T> = self
                .rows
                .iter()
                .filter_map(|row| self.single(row.names[0], platform))
                .collect();
            for data in T::consumer_all_owned(platform) {
                if matches
                    .iter()
                    .all(|existing| !std::ptr::eq(*existing, data))
                {
                    matches.push(data);
                }
            }
            matches.sort_by(|left, right| left.metadata().name.cmp(right.metadata().name));
            return matches;
        }
        self.rows
            .iter()
            .filter_map(|row| {
                row.entries
                    .iter()
                    .find(|entry| entry.platforms.contains(platform.mask()))
                    .map(|entry| &entry.data)
            })
            .collect()
    }

    /// Returns all platform variants for the logical row selected by name.
    #[must_use]
    pub fn get_row(&self, name: &str) -> &[PlatformData<T>] {
        self.row(name).map_or(&[], |row| row.entries)
    }

    /// Returns all generated logical rows.
    #[must_use]
    pub const fn rows(&self) -> &[CompatibilityRow<T>] {
        self.rows
    }

    /// Returns all matching platform variants for `platforms`, by row order.
    #[must_use]
    pub fn all(&self, platforms: PlatformMask) -> Vec<PlatformMatch<'static, T>> {
        self.rows
            .iter()
            .flat_map(|row| {
                row.entries.iter().flat_map(move |entry| {
                    entry
                        .platforms
                        .specific_platforms()
                        .filter(move |platform| platforms.contains(platform.mask()))
                        .map(move |platform| PlatformMatch {
                            platform,
                            data: &entry.data,
                        })
                })
            })
            .collect()
    }

    /// Returns matching variants for several names, preserving input-name and
    /// platform order.
    #[must_use]
    pub fn many<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        platforms: PlatformMask,
    ) -> Vec<PlatformMatch<'static, T>> {
        names
            .into_iter()
            .flat_map(|name| self.multiple(name, platforms))
            .collect()
    }

    /// Exact lookup alias for a single name.
    #[must_use]
    pub fn one(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        self.single(name, platform)
    }

    fn find_row(&self, name: &str) -> Option<&CompatibilityRow<T>> {
        let normalized = self.normalize(name);
        self.rows
            .iter()
            .find(|row| names_contain(row.names, normalized.as_ref()))
    }

    fn normalize<'a>(&self, name: &'a str) -> Cow<'a, str> {
        match self.normalizer {
            NameNormalizer::Modifier => normalize_modifier_name(name),
            NameNormalizer::Redirect => normalize_redirect_name(name),
            NameNormalizer::Plain => Cow::Borrowed(name),
        }
    }
}

fn names_contain(names: &[&str], query: &str) -> bool {
    names.contains(&query)
}

fn metadata_matches(metadata: &CompatibilityMetadata, query: &str) -> bool {
    metadata.name == query || metadata.aliases.contains(&query)
}

/// Normalizes modifier lookup names.
///
/// Any non-empty sequence made only of `_` denotes the canonical noop
/// modifier. Other names are retained; lookup otherwise remains exact.
#[must_use]
pub fn normalize_modifier_name(name: &str) -> Cow<'_, str> {
    if !name.is_empty() && name.bytes().all(|byte| byte == b'_') {
        Cow::Borrowed("_")
    } else {
        Cow::Borrowed(name)
    }
}

/// Normalizes a redirect name for compatibility lookup.
///
/// An `abp-resource:` prefix is removed and takes precedence over priority
/// parsing, matching the AGTree normalizer. Otherwise, a trailing colon followed
/// by an integer, including a negative integer, is treated as a priority suffix
/// and removed. Other colons and malformed suffixes are retained.
#[must_use]
pub fn normalize_redirect_name(name: &str) -> Cow<'_, str> {
    let prefix = "abp-resource:";
    if let Some(stripped) = name.strip_prefix(prefix) {
        return Cow::Borrowed(stripped);
    }
    if let Some((base, suffix)) = name.rsplit_once(':') {
        let integer = suffix
            .strip_prefix('-')
            .map_or(suffix, |without_sign| without_sign);
        if !integer.is_empty() && integer.bytes().all(|byte| byte.is_ascii_digit()) {
            return Cow::Owned(base.to_owned());
        }
    }
    Cow::Borrowed(name)
}

/// Parsed redirect-priority spelling.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RedirectPriority<'a> {
    /// Exact trailing integer, retaining a leading minus sign.
    pub raw: &'a str,
    /// Whether the integer is negative.
    pub negative: bool,
}

/// Redirect normalization details, including signed priority information.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct NormalizedRedirectName<'a> {
    /// Redirect identifier after removal of supported wrapper syntax.
    pub name: &'a str,
    /// Whether an `abp-resource:` prefix was present.
    pub abp_resource: bool,
    /// Parsed trailing integer priority, when present.
    pub priority: Option<RedirectPriority<'a>>,
}

/// Splits redirect wrapper/prefix syntax without parsing an expression body.
///
/// Unknown behavior returns the remaining text unchanged and `priority: None`.
#[must_use]
pub fn parse_redirect_name(name: &str) -> NormalizedRedirectName<'_> {
    let prefix = "abp-resource:";
    if let Some(stripped) = name.strip_prefix(prefix) {
        return NormalizedRedirectName {
            name: stripped,
            abp_resource: true,
            priority: None,
        };
    }
    if let Some((base, suffix)) = name.rsplit_once(':') {
        let digits = suffix.strip_prefix('-').unwrap_or(suffix);
        if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return NormalizedRedirectName {
                name: base,
                abp_resource: false,
                priority: Some(RedirectPriority {
                    raw: suffix,
                    negative: suffix.starts_with('-'),
                }),
            };
        }
    }
    NormalizedRedirectName {
        name,
        abp_resource: false,
        priority: None,
    }
}

static MODIFIERS: CompatibilityTable<ModifierData> = CompatibilityTable {
    rows: generated::MODIFIER_ROWS,
    normalizer: NameNormalizer::Modifier,
};

static REDIRECTS: CompatibilityTable<RedirectData> = CompatibilityTable {
    rows: generated::REDIRECT_ROWS,
    normalizer: NameNormalizer::Redirect,
};

static SCRIPTLETS: CompatibilityTable<ScriptletData> = CompatibilityTable {
    rows: generated::SCRIPTLET_ROWS,
    normalizer: NameNormalizer::Plain,
};

/// Returns the complete static modifier table.
#[must_use]
pub const fn modifiers() -> &'static CompatibilityTable<ModifierData> {
    &MODIFIERS
}

/// Returns the complete static redirect table.
#[must_use]
pub const fn redirects() -> &'static CompatibilityTable<RedirectData> {
    &REDIRECTS
}

/// Returns the complete static scriptlet table.
#[must_use]
pub const fn scriptlets() -> &'static CompatibilityTable<ScriptletData> {
    &SCRIPTLETS
}
