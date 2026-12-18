//! AGTree v5-style converter entry-point types.

use crate::compatibility_tables::SpecificPlatform;
use crate::errors::ConversionError;
use crate::generator::{FilterListGenerator, RuleGenerator};
use crate::nodes::{FilterList, Rule};
use crate::parser::{FilterListParseOptions, FilterListPipeline, ParseOptions, RuleParserPipeline};

use super::{ConversionOptions, convert_filter_list, convert_rule};

/// Uniform conversion result used by the high-level converter facade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversionResult<T> {
    /// Converted output, which may contain one or multiple items.
    pub result: T,
    /// Whether at least one semantic conversion occurred.
    pub converted: bool,
}

impl<T> ConversionResult<T> {
    /// Returns whether semantic conversion occurred.
    #[must_use]
    pub const fn is_converted(&self) -> bool {
        self.converted
    }
}

/// Converts one AST rule without mutation, reparsing, or I/O.
#[derive(Copy, Clone, Debug, Default)]
pub struct RuleConverter;

impl RuleConverter {
    /// Converts one rule with explicit destination options.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported or incompatible output.
    pub fn convert(
        rule: &Rule,
        options: &ConversionOptions,
    ) -> Result<ConversionResult<Vec<Rule>>, ConversionError> {
        let converted = convert_rule(rule, options)?;
        Ok(ConversionResult {
            result: converted.rules,
            converted: converted.converted,
        })
    }

    /// Converts one rule to the default AdGuard concrete target.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported or incompatible output.
    pub fn convert_to_adg(rule: &Rule) -> Result<ConversionResult<Vec<Rule>>, ConversionError> {
        Self::convert(
            rule,
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
    }

    /// Converts one rule to the default uBlock Origin concrete target.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported or incompatible output.
    pub fn convert_to_ubo(rule: &Rule) -> Result<ConversionResult<Vec<Rule>>, ConversionError> {
        Self::convert(
            rule,
            &ConversionOptions::new(SpecificPlatform::UboExtChrome),
        )
    }

    /// Converts one rule to the default Adblock Plus concrete target.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported or incompatible output.
    pub fn convert_to_abp(rule: &Rule) -> Result<ConversionResult<Vec<Rule>>, ConversionError> {
        Self::convert(
            rule,
            &ConversionOptions::new(SpecificPlatform::AbpExtChrome),
        )
    }
}

/// Converts a complete filter-list AST transactionally.
#[derive(Copy, Clone, Debug, Default)]
pub struct FilterListConverter;

impl FilterListConverter {
    /// Converts all rules in source order.
    ///
    /// # Errors
    ///
    /// Returns the first typed conversion error and exposes no partial list.
    pub fn convert(
        filter_list: &FilterList,
        options: &ConversionOptions,
    ) -> Result<ConversionResult<FilterList>, ConversionError> {
        let converted = convert_filter_list(filter_list, options)?;
        Ok(ConversionResult {
            result: converted.filter_list,
            converted: converted.converted,
        })
    }

    /// Converts a list to the default AdGuard concrete target.
    ///
    /// # Errors
    ///
    /// Returns the first typed conversion error.
    pub fn convert_to_adg(
        filter_list: &FilterList,
    ) -> Result<ConversionResult<FilterList>, ConversionError> {
        Self::convert(
            filter_list,
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
    }

    /// Converts a list to the default uBlock Origin concrete target.
    ///
    /// # Errors
    ///
    /// Returns the first typed conversion error.
    pub fn convert_to_ubo(
        filter_list: &FilterList,
    ) -> Result<ConversionResult<FilterList>, ConversionError> {
        Self::convert(
            filter_list,
            &ConversionOptions::new(SpecificPlatform::UboExtChrome),
        )
    }

    /// Converts a list to the default Adblock Plus concrete target.
    ///
    /// # Errors
    ///
    /// Returns the first typed conversion error.
    pub fn convert_to_abp(
        filter_list: &FilterList,
    ) -> Result<ConversionResult<FilterList>, ConversionError> {
        Self::convert(
            filter_list,
            &ConversionOptions::new(SpecificPlatform::AbpExtChrome),
        )
    }
}

/// Parse/convert/generate convenience facade for raw rule text.
///
/// Raw input parsing enables the optional structured HTML body solely so the
/// converter can apply its bounded text-selector bridges without reparsing a
/// semantic AST.
#[derive(Copy, Clone, Debug, Default)]
pub struct RawRuleConverter;

impl RawRuleConverter {
    /// Converts one raw rule through the owned AST.
    ///
    /// # Errors
    ///
    /// Returns a parse, conversion, or generation failure as a conversion
    /// error.
    pub fn convert(
        raw_rule: &str,
        parse_options: &ParseOptions,
        conversion_options: &ConversionOptions,
    ) -> Result<ConversionResult<Vec<String>>, ConversionError> {
        let mut parse_options = parse_options.clone();
        parse_options.parse_html_filtering_bodies = true;
        let mut parser = RuleParserPipeline::default();
        let rule = parser
            .parse_with_options(raw_rule, &parse_options)
            .map_err(conversion_error_from_parse)?;
        let converted = RuleConverter::convert(&rule, conversion_options)?;
        if !converted.converted {
            return Ok(ConversionResult {
                result: vec![raw_rule.to_owned()],
                converted: false,
            });
        }
        let result = converted
            .result
            .iter()
            .map(RuleGenerator::generate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(conversion_error_from_generation)?;
        Ok(ConversionResult {
            result,
            converted: true,
        })
    }

    /// Converts raw rule text to AdGuard syntax.
    ///
    /// # Errors
    ///
    /// Returns a parse, conversion, or generation failure.
    pub fn convert_to_adg(
        raw_rule: &str,
    ) -> Result<ConversionResult<Vec<String>>, ConversionError> {
        Self::convert(
            raw_rule,
            &ParseOptions::default(),
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
    }
}

/// Parse/convert/generate convenience facade for raw filter-list text.
///
/// Each parsed HTML filtering body is structured for the same bounded
/// conversion contract as [`RawRuleConverter`].
#[derive(Copy, Clone, Debug, Default)]
pub struct RawFilterListConverter;

impl RawFilterListConverter {
    /// Converts raw filter-list text with explicit parse and conversion options.
    ///
    /// # Errors
    ///
    /// Returns a parse, conversion, or generation failure.
    pub fn convert(
        raw_filter_list: &str,
        parse_options: &FilterListParseOptions,
        conversion_options: &ConversionOptions,
    ) -> Result<ConversionResult<String>, ConversionError> {
        let mut parse_options = parse_options.clone();
        parse_options.parser.parse_html_filtering_bodies = true;
        let list = FilterListPipeline::default()
            .parse_with_options(raw_filter_list, &parse_options)
            .map_err(conversion_error_from_parse)?;
        let converted = FilterListConverter::convert(&list, conversion_options)?;
        if !converted.converted {
            return Ok(ConversionResult {
                result: raw_filter_list.to_owned(),
                converted: false,
            });
        }
        let result = FilterListGenerator::generate(&converted.result)
            .map_err(conversion_error_from_generation)?;
        Ok(ConversionResult {
            result,
            converted: true,
        })
    }

    /// Converts raw filter-list text to AdGuard syntax.
    ///
    /// # Errors
    ///
    /// Returns a parse, conversion, or generation failure.
    pub fn convert_to_adg(
        raw_filter_list: &str,
    ) -> Result<ConversionResult<String>, ConversionError> {
        Self::convert(
            raw_filter_list,
            &FilterListParseOptions::default(),
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
    }
}

fn conversion_error_from_parse(error: crate::errors::ParseError) -> ConversionError {
    use crate::errors::ConversionErrorKind;
    let message = error.to_string();
    match error.span() {
        Some(span) => ConversionError::at(ConversionErrorKind::InvalidRule, message, span),
        None => ConversionError::new(ConversionErrorKind::InvalidRule, message),
    }
}

fn conversion_error_from_generation(error: crate::errors::GenerationError) -> ConversionError {
    use crate::errors::ConversionErrorKind;
    let message = error.to_string();
    match error.span() {
        Some(span) => ConversionError::at(ConversionErrorKind::InvalidRule, message, span),
        None => ConversionError::new(ConversionErrorKind::InvalidRule, message),
    }
}
