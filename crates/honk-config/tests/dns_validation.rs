use honk_config::Config;
use honk_config::diagnostic::{DetailedDiagnostic, Severity};
use honk_config::dns::{DnsCond, DnsRequestAction, DnsRequestRule, DnsTagMatcher};

fn subtag_config(upstream: &str, rule: &str) -> (Config, Vec<DetailedDiagnostic>) {
    let mut diagnostics = Vec::new();
    let config = honk_config::parser::parse_dae_config_with_detailed_diagnostics(
        &format!(
            "dns {{\n upstream {{\n  providerdoh: 'https://203.0.113.1/dns-query'{upstream}\n }}\n routing {{\n  request {{\n   {rule}\n   fallback: providerdoh\n  }}\n }}\n}}\n"
        ),
        &mut diagnostics,
    )
    .unwrap();
    (config, diagnostics)
}

fn assert_subtag_rule_dropped_with_warning(
    config: &Config,
    diagnostics: &[DetailedDiagnostic],
    code: &str,
    setting: &str,
) {
    assert!(
        config.dns.routing.request.rules.is_empty(),
        "non-compliant subtag rule must be dropped: {diagnostics:?}"
    );
    config.validate().unwrap();
    let warnings: Vec<_> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == code)
        .collect();
    assert_eq!(warnings.len(), 1, "{code} warning: {diagnostics:?}");
    assert_eq!(warnings[0].severity, Severity::Warning);
    assert_eq!(warnings[0].setting.to_string(), setting);
    assert_eq!(warnings[0].entry_index, Some(1));
}

fn dns_validation_fixture(name: &str) -> Config {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dns-validation")
        .join(name);
    let source = std::fs::read_to_string(&path).unwrap();
    if name.ends_with(".json") {
        Config::from_json_str(&source).unwrap()
    } else if name.ends_with(".toml") {
        Config::from_file(path.to_str().unwrap()).unwrap()
    } else {
        honk_config::parser::parse_dae_config(&source).unwrap()
    }
}

fn assert_missing_dns_upstream(config: &Config, location: &str, target: &str) {
    let error = config
        .validate_detailed()
        .expect_err("undeclared DNS target must fail");
    assert_eq!(
        error.category,
        honk_config::error::ErrorCategory::Validation
    );
    assert_eq!(error.diagnostic.code, "unknown-dns-upstream");
    assert_eq!(error.diagnostic.setting.to_string(), location);
    let mut corrected = config.clone();
    let mut declaration = corrected.dns.upstream[0].clone();
    declaration.name = target.into();
    corrected.dns.upstream.push(declaration);
    corrected.validate().unwrap();
}

fn assert_missing_legacy_fallback(config: &Config, expected_code: &str) {
    let error = config
        .validate_detailed()
        .expect_err("legacy fallback without a declaration must fail");
    assert_eq!(
        error.category,
        honk_config::error::ErrorCategory::Validation
    );
    assert_eq!(error.diagnostic.code, expected_code);
    assert_eq!(error.diagnostic.setting.to_string(), "dns.routing.fallback");
    let mut corrected = config.clone();
    corrected.dns.routing.fallback = "default".into();
    corrected.validate().unwrap();
}

#[test]
fn test_validate_rejects_dns_request_rule_target() {
    let config = dns_validation_fixture("request-rule-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "missing");
}

#[test]
fn test_validate_rejects_dns_request_fallback_target() {
    let config = dns_validation_fixture("request-fallback-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.fallback", "missing");
}

#[test]
fn test_validate_rejects_dns_implicit_fallback_after_catch_all() {
    let config = dns_validation_fixture("explicit-only-alidns-catchall.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.fallback", "default");
}

#[test]
fn test_validate_rejects_dns_implicit_fallback_without_request_routing() {
    let config = dns_validation_fixture("explicit-only-alidns.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.fallback", "default");
}

#[test]
fn test_validate_rejects_dns_response_rule_target() {
    let config = dns_validation_fixture("response-rule-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.response.rules[1].action", "missing");
}

#[test]
fn test_validate_rejects_dns_response_fallback_target() {
    let config = dns_validation_fixture("response-fallback-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.response.fallback", "missing");
}

#[test]
fn test_validate_rejects_dae_uppercase_declaration_mismatch() {
    let config = dns_validation_fixture("dae-uppercase-request-mismatch.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "alidns");

    let config = dns_validation_fixture("dae-uppercase-response-mismatch.dae");
    assert_missing_dns_upstream(&config, "dns.routing.response.rules[1].action", "alidns");
    dns_validation_fixture("dae-lowercase-declaration.dae")
        .validate()
        .unwrap();
}

#[test]
fn test_validate_accepts_dns_empty_upstreams_with_terminal_fallback() {
    dns_validation_fixture("empty-terminal-fallback.dae")
        .validate()
        .unwrap();
    let config = dns_validation_fixture("empty-asis-fallback.dae");
    config.validate().unwrap();
}

#[test]
fn test_validate_accepts_named_dns_response_fallback() {
    let config = dns_validation_fixture("response-named-fallback.dae");
    config.validate().unwrap();
}

#[test]
fn test_validate_rejects_effective_legacy_dns_rule_target() {
    let config = dns_validation_fixture("legacy-rule-missing.json");
    assert_missing_dns_upstream(&config, "dns.routing.rules[1].upstream", "missing");
}

#[test]
fn test_validate_rejects_omitted_legacy_dns_fallback() {
    let config = dns_validation_fixture("legacy-fallback-omitted.json");
    assert_missing_legacy_fallback(&config, "missing-dns-fallback");
}

#[test]
fn test_validate_rejects_empty_legacy_dns_fallback() {
    let config = dns_validation_fixture("legacy-fallback-empty.toml");
    assert_missing_legacy_fallback(&config, "empty-dns-fallback");
    let mut declared_empty = config.clone();
    let mut upstream = declared_empty.dns.upstream[0].clone();
    upstream.name.clear();
    declared_empty.dns.upstream.push(upstream);
    declared_empty.validate().unwrap();
}

#[test]
fn test_validate_rejects_effective_legacy_dns_fallback_target() {
    let config = dns_validation_fixture("legacy-fallback-missing.json");
    assert_missing_legacy_fallback(&config, "unknown-dns-upstream");
}

#[test]
fn test_validate_rejects_promoted_legacy_dns_fallback_target() {
    let config = dns_validation_fixture("legacy-promotion-missing.json");
    assert_missing_legacy_fallback(&config, "unknown-dns-upstream");
}

#[test]
fn test_validate_accepts_legacy_dns_exact_case() {
    let config = dns_validation_fixture("legacy-exact-case.json");
    config.validate().unwrap();
}

#[test]
fn test_validate_rejects_last_legacy_dns_rule_target() {
    let mut config = dns_validation_fixture("legacy-exact-case.json");
    let mut last_rule = config.dns.routing.rules[0].clone();
    last_rule.domain = "last.example".into();
    last_rule.upstream = "missing".into();
    config.dns.routing.rules.push(last_rule);
    assert_missing_dns_upstream(&config, "dns.routing.rules[2].upstream", "missing");
}

#[test]
fn test_validate_accepts_legacy_dns_upstream_sentinel_without_rules() {
    let config = dns_validation_fixture("legacy-sentinel-upstream.json");
    config.validate().unwrap();
    let mut config = dns_validation_fixture("legacy-sentinel-upstream.json");
    config.dns.routing.fallback.clear();
    config.validate().unwrap();

    let config = dns_validation_fixture("legacy-sentinel-rules.json");
    assert_missing_legacy_fallback(&config, "missing-dns-fallback");
    let mut declared_sentinel = config.clone();
    let mut upstream = declared_sentinel.dns.upstream[0].clone();
    upstream.name = "upstream".into();
    declared_sentinel.dns.upstream.push(upstream);
    declared_sentinel.validate().unwrap();
}

#[test]
fn test_validate_typed_api_new_request_rules_ignore_legacy_fields() {
    let mut config = dns_validation_fixture("dae-lowercase-declaration.dae");
    config.dns.routing.rules.push(honk_config::dns::DnsRule {
        domain: "ignored.example".into(),
        upstream: "missing".into(),
    });
    config.dns.routing.fallback = "missing".into();
    config.validate().unwrap();
    assert_eq!(
        config.dns.routing.effective_request().as_ref(),
        &config.dns.routing.request,
    );
}

#[test]
fn test_validate_typed_api_legacy_rules_precede_new_request_fallback() {
    let mut config = dns_validation_fixture("dae-lowercase-declaration.dae");
    config.dns.routing.request.rules.clear();
    let legacy = dns_validation_fixture("legacy-exact-case.json");
    config.dns.upstream = legacy.dns.upstream;
    config.dns.routing.rules = legacy.dns.routing.rules;
    config.dns.routing.fallback = legacy.dns.routing.fallback;
    config.dns.routing.response = legacy.dns.routing.response;
    config.dns.routing.request.fallback =
        honk_config::dns::DnsRequestAction::Upstream("missing".into());
    config.validate().unwrap();
    assert_eq!(
        config.dns.routing.effective_request().as_ref(),
        &config.dns.routing.convert_legacy_rules(),
    );
}

fn quoted_upstream_config(declared: &str, target: &str) -> Config {
    let source = format!(
        "dns {{
    upstream {{
        {declared}: 'udp://192.0.2.1:53'
    }}
    routing {{
        request {{
            qname(full: quoted.example) -> {target}
            fallback: {target}
        }}
        response {{
            upstream({target}) && ip(192.0.2.0/24) -> {target}
            fallback: {target}
        }}
    }}
}}
"
    );
    honk_config::parser::parse_dae_config(&source).unwrap()
}

#[test]
fn test_validate_resolves_dns_upstream_names_across_quote_styles() {
    use honk_config::dns::{DnsCond, DnsRequestAction, DnsResponseAction};
    for (declared, target, name) in [
        ("'my dns'", "'my dns'", "my dns"),
        ("\"my dns\"", "\"my dns\"", "my dns"),
        ("'my dns'", "\"my dns\"", "my dns"),
        ("\"my dns\"", "'my dns'", "my dns"),
        ("alidns", "'alidns'", "alidns"),
        ("'alidns'", "alidns", "alidns"),
    ] {
        let config = quoted_upstream_config(declared, target);
        config
            .validate()
            .unwrap_or_else(|error| panic!("{declared} -> {target}: {error:?}"));
        let dns = &config.dns;
        assert_eq!(dns.upstream[0].name, name);
        let upstream = DnsRequestAction::Upstream(name.into());
        assert_eq!(dns.routing.request.rules[0].action, upstream);
        assert_eq!(dns.routing.request.fallback, upstream);
        assert_eq!(dns.routing.fallback, name);
        let requery = DnsResponseAction::Upstream(name.into());
        assert_eq!(dns.routing.response.rules[0].action, requery);
        assert_eq!(dns.routing.response.fallback, requery);
        assert_eq!(
            dns.routing.response.rules[0].conditions[0],
            DnsCond::Upstream {
                not: false,
                names: vec![name.into()],
            },
        );
    }
}

#[test]
fn test_validate_rejects_unknown_quoted_dns_upstream_name() {
    let mut config = quoted_upstream_config("'my dns'", "'my dns'");
    config.dns.routing.request.rules[0].action =
        honk_config::dns::DnsRequestAction::Upstream("'my dns'".into());
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "'my dns'");

    let config = quoted_upstream_config("'my dns'", "\"other dns\"");
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "other dns");
}

#[test]
fn subtag_rules_need_a_direct_upstream_and_only_qname() {
    let accepted = "subtag(MyAirport) && qname(suffix: private.example) -> providerdoh";
    let (config, diagnostics) = subtag_config(" -> direct", accepted);
    config.validate().unwrap();
    assert_eq!(config.dns.routing.request.rules.len(), 1);
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.starts_with("subtag-dns-")),
        "compliant rule must not warn: {diagnostics:?}"
    );
    for (upstream, rule, code, setting) in [
        (
            "",
            accepted,
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            " -> proxy",
            accepted,
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            " -> direct\n  providerdoh: 'https://203.0.113.2/dns-query' -> proxy",
            accepted,
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            " -> proxy\n  providerdoh: 'https://203.0.113.2/dns-query' -> direct",
            accepted,
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            " -> direct",
            "subtag(MyAirport) -> asis",
            "subtag-dns-action",
            "dns.routing.request.rules[1].action",
        ),
        (
            " -> direct",
            "subtag(MyAirport) && qtype(aaaa) -> providerdoh",
            "subtag-dns-condition",
            "dns.routing.request.rules[1].conditions",
        ),
    ] {
        let (config, diagnostics) = subtag_config(upstream, rule);
        assert_subtag_rule_dropped_with_warning(&config, &diagnostics, code, setting);
    }
}

#[test]
fn subtag_sip_companion_and_reject_warn_and_drop() {
    for (rule, code, setting) in [
        (
            "subtag(MyAirport) && sip(10.0.0.0/8) -> providerdoh",
            "subtag-dns-condition",
            "dns.routing.request.rules[1].conditions",
        ),
        (
            "subtag(MyAirport) -> reject",
            "subtag-dns-action",
            "dns.routing.request.rules[1].action",
        ),
    ] {
        let (config, diagnostics) = subtag_config(" -> direct", rule);
        assert_subtag_rule_dropped_with_warning(&config, &diagnostics, code, setting);
    }
}

#[test]
fn subtag_compliant_rules_and_ordinary_rules_are_kept() {
    let mut diagnostics = Vec::new();
    let config = honk_config::parser::parse_dae_config_with_detailed_diagnostics(
        "dns {\n upstream {\n  providerdoh: 'https://203.0.113.1/dns-query' -> direct\n  providerproxy: 'https://203.0.113.2/dns-query' -> proxy\n }\n routing {\n  request {\n   subtag(MyAirport) && qname(suffix: private.example) -> providerdoh\n   qname(suffix: example.com) -> providerproxy\n   fallback: providerdoh\n  }\n }\n}\n",
        &mut diagnostics,
    )
    .unwrap();
    config.validate().unwrap();
    assert_eq!(config.dns.routing.request.rules.len(), 2);
    assert!(matches!(
        config.dns.routing.request.rules[0].conditions[0],
        DnsCond::Subtag { .. }
    ));
    // The prune only touches rules containing `subtag()`: an ordinary rule
    // naming the same non-direct upstream stays.
    assert_eq!(
        config.dns.routing.request.rules[1].action,
        DnsRequestAction::Upstream("providerproxy".into())
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.starts_with("subtag-dns-")),
        "kept rules must not warn: {diagnostics:?}"
    );
}

#[test]
fn subtag_warnings_use_original_rule_positions() {
    let mut diagnostics = Vec::new();
    let config = honk_config::parser::parse_dae_config_with_detailed_diagnostics(
        "dns {\n upstream {\n  providerdoh: 'https://203.0.113.1/dns-query' -> direct\n }\n routing {\n  request {\n   subtag(MyAirport) && qtype(aaaa) -> providerdoh\n   subtag(MyAirport) -> reject\n   subtag(MyAirport) && qname(suffix: private.example) -> providerdoh\n   fallback: providerdoh\n  }\n }\n}\n",
        &mut diagnostics,
    )
    .unwrap();
    config.validate().unwrap();
    assert_eq!(config.dns.routing.request.rules.len(), 1);
    assert!(matches!(
        config.dns.routing.request.rules[0].conditions[0],
        DnsCond::Subtag { .. }
    ));
    let warnings: Vec<_> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code.starts_with("subtag-dns-"))
        .collect();
    assert_eq!(warnings.len(), 2, "{diagnostics:?}");
    assert_eq!(warnings[0].code, "subtag-dns-condition");
    assert_eq!(
        warnings[0].setting.to_string(),
        "dns.routing.request.rules[1].conditions"
    );
    assert_eq!(warnings[0].entry_index, Some(1));
    assert_eq!(warnings[1].code, "subtag-dns-action");
    assert_eq!(
        warnings[1].setting.to_string(),
        "dns.routing.request.rules[2].action"
    );
    assert_eq!(warnings[1].entry_index, Some(2));
}

#[test]
fn subtag_validation_still_rejects_hand_built_rules() {
    // The parser drops non-compliant rules, but validation still guards
    // configs built without it.
    let (mut config, _) = subtag_config(
        " -> direct",
        "subtag(MyAirport) && qname(suffix: private.example) -> providerdoh",
    );
    config.dns.routing.request.rules.push(DnsRequestRule {
        conditions: vec![
            DnsCond::Subtag {
                not: false,
                tags: vec![DnsTagMatcher::Exact("MyAirport".into())],
            },
            DnsCond::Qtype {
                not: false,
                types: vec![28],
            },
        ],
        action: DnsRequestAction::Upstream("providerdoh".into()),
    });
    let error = config
        .validate_detailed()
        .expect_err("hand-built non-compliant subtag rule must fail validation");
    assert_eq!(error.diagnostic.code, "subtag-dns-condition");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.request.rules[2].conditions"
    );
    assert_eq!(error.diagnostic.entry_index, Some(2));
    config.dns.routing.request.rules[1] = DnsRequestRule {
        conditions: vec![DnsCond::Subtag {
            not: false,
            tags: vec![DnsTagMatcher::Regex("^a{1".into())],
        }],
        action: DnsRequestAction::Upstream("providerdoh".into()),
    };
    let error = config
        .validate_detailed()
        .expect_err("hand-built invalid subtag regex must fail validation");
    assert_eq!(error.diagnostic.code, "subtag-dns-regex");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.request.rules[2].conditions"
    );
    assert_eq!(error.diagnostic.entry_index, Some(2));
}

#[test]
fn subtag_invalid_regex_warns_and_drops_at_parse() {
    // An invalid regex warns and drops the rule at parse time; the load succeeds.
    let (config, diagnostics) = subtag_config(" -> direct", "subtag(regex:^a{1) -> providerdoh");
    assert_subtag_rule_dropped_with_warning(
        &config,
        &diagnostics,
        "subtag-dns-regex",
        "dns.routing.request.rules[1].conditions",
    );
    // Controls: a valid regex and non-regex tags validate fine.
    for rule in [
        "subtag(regex:^a{1,2}$) -> providerdoh",
        "subtag(keyword:foo) -> providerdoh",
        "subtag(MyAirport) -> providerdoh",
    ] {
        let (config, diagnostics) = subtag_config(" -> direct", rule);
        config.validate().unwrap();
        assert_eq!(config.dns.routing.request.rules.len(), 1);
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.code.starts_with("subtag-dns-")),
            "{rule}: {diagnostics:?}"
        );
    }
}

#[test]
fn qname_regexes_are_compiled_by_validation() {
    let config = |rule: &str| {
        honk_config::parser::parse_dae_config(&format!(
            "dns {{\n upstream {{\n  providerdoh: 'https://203.0.113.1/dns-query' -> direct\n }}\n routing {{\n  request {{\n   {rule}\n   fallback: providerdoh\n  }}\n }}\n}}\n"
        ))
        .unwrap()
    };
    // An invalid regex fails validation now, not at router construction.
    let error = config("qname(regex:() -> providerdoh")
        .validate_detailed()
        .expect_err("invalid qname regex must fail validation");
    assert_eq!(error.diagnostic.code, "qname-dns-regex");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.request.rules[1].conditions"
    );
    // The entry index follows the offending rule, not the first rule.
    let error = config("qname(full:example.com) -> providerdoh\n   qname(regex:() -> providerdoh")
        .validate_detailed()
        .expect_err("invalid qname regex in the second rule must fail validation");
    assert_eq!(error.diagnostic.code, "qname-dns-regex");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.request.rules[2].conditions"
    );
    // Negation does not excuse an invalid regex: the pattern itself must compile.
    let error = config("!qname(regex:() -> providerdoh")
        .validate_detailed()
        .expect_err("invalid negated qname regex must fail validation");
    assert_eq!(error.diagnostic.code, "qname-dns-regex");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.request.rules[1].conditions"
    );
    // Controls: a valid regex and non-regex matchers validate fine.
    config("qname(regex:^a{1,2}$) -> providerdoh")
        .validate()
        .unwrap();
    config("qname(full:example.com) -> providerdoh")
        .validate()
        .unwrap();
    config("qname(keyword:foo) -> providerdoh")
        .validate()
        .unwrap();
}

#[test]
fn legacy_qname_regex_is_compiled_by_validation() {
    let config = |domain: &str| {
        honk_config::Config::from_json_str(&format!(
            r#"{{"dns": {{"upstream": [{{"name": "default", "address": "192.0.2.1:53"}}], "routing": {{"rules": [{{"domain": "{domain}", "upstream": "default"}}], "fallback": "default"}}}}}}"#
        ))
        .unwrap()
    };
    let error = config("regex:(")
        .validate_detailed()
        .expect_err("invalid legacy qname regex must fail validation");
    assert_eq!(error.diagnostic.code, "qname-dns-regex");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.rules[1].domain"
    );
    // Controls: a valid regex and non-regex domains validate fine.
    config("regex:^a{1,2}$").validate().unwrap();
    config("example.com").validate().unwrap();
}

#[test]
fn response_qname_regex_is_compiled_by_validation() {
    let config = |rule: &str| {
        honk_config::parser::parse_dae_config(&format!(
            "dns {{\n upstream {{\n  providerdoh: 'https://203.0.113.1/dns-query' -> direct\n }}\n routing {{\n  request {{\n   fallback: providerdoh\n  }}\n  response {{\n   {rule}\n   fallback: accept\n  }}\n }}\n}}\n"
        ))
        .unwrap()
    };
    let error = config("qname(regex:() -> reject")
        .validate_detailed()
        .expect_err("invalid response qname regex must fail validation");
    assert_eq!(error.diagnostic.code, "qname-dns-regex");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.response.rules[1].conditions"
    );
    config("qname(regex:^a{1,2}$) -> reject")
        .validate()
        .unwrap();
}
