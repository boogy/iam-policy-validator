# Changelog

All notable changes to IAM Policy Validator are documented in this file.

The format is based on [Common Changelog](https://common-changelog.org/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.33.2] - 2026-12-21

### Fixed

- Reject a colon in an ARN's resource ID in `action_resource_matching` only where it stands for the `/` separator, so names containing one, such as the Glue connection `connection/aws:s3tables` and S3 object keys, no longer raise `resource_mismatch`; `bucket1:*` for `bucket1/*` and `user:alice` are still rejected ([#259])

[#259]: https://github.com/boogy/iam-policy-validator/pull/259

## [1.33.1] - 2026-12-15

### Changed

- Refresh locked dependencies, including boto3 and botocore 1.45.0, httpx 0.29.0, FastMCP 4.2.10 and ruff 0.17.7; minimum supported versions are unchanged. ([#258])
- Update the GitHub Action's pinned `astral-sh/setup-uv` to 10.4.2 and `github/codeql-action/upload-sarif` to 4.39.6. ([#256])

[#256]: https://github.com/boogy/iam-policy-validator/pull/256
[#258]: https://github.com/boogy/iam-policy-validator/pull/258

## [1.33.0] - 2026-11-25

### Changed

- Build the MCP Docker images (uvicorn and Lambda) on Python 3.14, taken from `.python-version` via the `PYTHON_VERSION` build argument (was 3.13). ([#240])
- Change the finding ids of `action_condition_enforcement` requirement, detection and config-problem findings and of `principal_validation` `blocked_principal`, `unauthorized_principal`, requirement and config-problem findings, which now carry a `finding_key`; there is no fallback to the old ids, so findings ignored on an earlier version show up again and must be re-ignored. See Fixed for each. ([#240])
- Apply a check-level `ignore_patterns` entry that names `action` together with another field (e.g. `filepath`) only to findings matching every field, as documented; `sensitive_action` and privilege-escalation detection filtered that entry's actions in every file. ([#240])

### Added

- Add `if:` branches to `action_condition_enforcement` requirements. Each branch scopes its `required_conditions` by statement `effect` (`Allow`, `Deny` or both; `Allow` when omitted), a `resource` or `not_resource` regex (anchored full match), and may override `severity`. Overlapping branches report a finding for the same condition entry once (whatever its key order, `severity`, `description`, `example`, `message` or null-valued keys), at its highest severity; `none_of` flags only `Allow` statements. `resource` and `not_resource` are mutually exclusive in a branch. Malformed branches are reported as `invalid_condition_requirement`; requirements without `if` keep their semantics (see Fixed for malformed-shape handling). ([#240])
- Add `examples/configs/action-condition-branches.yaml` and worked `if:` examples (resource only, effect and resource, `not_resource`, both effects, top-level conditions beside `if`) to the advanced-checks guide. ([#240])
- Document `if:` branches in the Claude Code skill and bump the plugin version to 1.33.0 so installs pick it up. ([#240])

### Fixed

- Keep a `principal_condition_requirements` requirement whose severity is in `hide_severities` out of the merged finding; its principals were added to a visible finding, and a hidden requirement matching `"*"` changed that finding's id. ([#240])
- Report a requirement-level `ignore_patterns` in `action_condition_enforcement` that is not a list of mappings as `invalid_condition_requirement` and keep enforcing the requirement; a mapping or string value failed the check. ([#240])
- Give malformed `if` branches of different `action_condition_enforcement` requirements with the same actions and problem distinct findings; they were reported once. ([#240])
- Report the lower-severity duplicate of an `action_condition_enforcement` finding whose most severe copy is hidden by `hide_severities`; dedup kept the hidden copy and the registry then dropped it, so nothing was reported. ([#240])
- Match a wildcard statement against `action_condition_enforcement` `action_patterns` when the service's actions cannot be fetched (offline, fetch error) whenever a top-level alternative's literal prefix is compatible with the statement's (an alternative without one, such as `.*Delete.*`, matches a whole-service wildcard such as `s3:*` and is otherwise matched as a regex against the statement's text before the first `*`), and log the fallback at debug level (warning for an unexpected error); `iam:*` escaped `^iam:Create.*` there. ([#240])
- Honour a tuple or set `hide_severities` from an SDK dict config when `sensitive_action` dedups against `action_condition_enforcement`; only a list or string was read, so a hidden finding still silenced `sensitive_action`. ([#240])
- `sensitive_action` no longer suppresses a finding for an action whose every `action_condition_enforcement` finding is dropped by a condition entry's own `severity: none` or by `hide_severities` (the check's, else `settings`), and no longer reports one that an entry-level severity keeps although the requirement's is `none`. ([#240])
- `sensitive_action` no longer suppresses a finding for an action whose `action_condition_enforcement` requirement or `if` branch has `severity: none`, or whose default-layer (`requirements` / `policy_level_requirements`) requirement `ignore_patterns` skips the file; neither check reported the missing condition. ([#240])
- Document that `action_patterns` is a prefix match, unlike an `if` branch's anchored `resource`. ([#240])
- `action_condition_enforcement` enforces a requirement with only `action_patterns` on a statement granting `Action: "*"`, as it already did for one with `actions`; such a statement got no finding. ([#240])
- Report an `action_patterns` requirement's config problems for a policy whose statement uses `NotAction`, as for one granting `Action: "*"`; they were suppressed there. ([#240])
- `sensitive_action` recomputes the actions `action_condition_enforcement` enforces on every statement instead of caching them per config object, so a requirement added in place to an SDK `ValidatorConfig` dict no longer leaves `sensitive_action` reporting an action that is now enforced. ([#240])
- Treat a string `action_condition_enforcement` `action_patterns` as one regex, like a string `actions`; it was split per character, so `^` matched every action. Report a non-list `action_patterns`, a non-string element in it or a regex that does not compile as `invalid_condition_requirement` instead of failing the check. ([#240])
- Require every `action_condition_enforcement` `all_of` action to be granted by name; with `action_patterns` set, one pattern match filled every `all_of` slot, so a statement granting only `iam:PassRole` was reported as granting all of them. ([#240])
- Disable the `principal_validation` allowlist when `allowed_principals` is `""`, as before; it flagged every principal as unauthorized without reporting a config problem. ([#240])
- Ignore a condition entry's custom `message` in `action_condition_enforcement` and `principal_validation` finding ids, like `severity`, `description` and `example`, so rewording it no longer changes ids and breaks ignores; and report an invalid entry `severity` once for entries differing only in key order. ([#240])
- Report a malformed entry, unknown or non-list group, scalar `required_conditions` or invalid entry `severity` in `principal_condition_requirements` once per policy (`statement_index: -1`), like `action_condition_enforcement`; it was reported once per evaluated statement. ([#240])
- Label a policy-level finding (`statement_index: -1`) as `Policy-level` in the HTML report instead of `Statement Global`. ([#240])
- Label a policy-level finding (`statement_index: -1`) as `Policy-level` in PR comments instead of `Statement[-1]`. ([#240])
- Keep the default requirement under `merge_strategy: per_action_override` when the user rule is a multi-action `all_of` or a `none_of`; the narrower rule dropped enforcement of the default's action. ([#240])
- Keep the default requirement under `merge_strategy: per_action_override` when the user rule's `required_conditions` (or every `Allow`-wide `if` branch) holds no evaluable entry, e.g. only `none_of`, a keyless entry, or an entry with both `condition_key` and `all_of`; such a rule enforces nothing, so the default's action went unchecked. Ownership now uses the same test as `enforced_actions`. ([#240])
- Report an `action_condition_enforcement` `any_of` entry once when overlapping `if` branches list the same set in a different order, at its highest severity; each order got its own finding id. ([#240])
- Replace a default requirement under `merge_strategy: per_action_override` when the user action covers it case-insensitively or by glob (`IAM:PassRole`, `iam:Pass*`); both rules applied. A default keeps the list or `any_of` actions the user rule does not cover (a user `s3:Put*` no longer drops a default's `s3:GetObject`); one with `action_patterns` is still dropped on overlap. ([#240])
- Match a `principal_condition_requirements` pattern against both spellings of an account principal (bare account id and its root ARN); the requirement was silently unenforced for the other spelling. ([#240])
- Quote each matching principal once in `principal_condition_requirements` messages when several patterns match it or the statement repeats it. ([#240])
- Keep the default requirement under `merge_strategy: per_action_override` when the user rule's `if` branches skip some `Allow` statements, and read a mapping-form default's owned actions instead of its group names. ([#240])
- Give distinct finding ids to `principal_condition_requirements` findings that differ only in their condition entry, condition group or forbidden value, and to `action_condition_enforcement` config problems of one requirement, so PR comments and ignores no longer collide; the ids survive a JSON report round trip (`post-to-pr --report`). ([#240])
- Own the `any_of` actions and a single-entry `all_of` action of an `action_condition_enforcement` requirement that sets both groups, since each group is enforced on its own: `sensitive_action` no longer duplicates their findings, and the requirement replaces a default for those actions under `merge_strategy: per_action_override`. ([#240])
- Derive `principal_validation` requirement finding ids from the condition entry and its group (a list entry and the same entry under `all_of` being one), not from the message or principal patterns, so ids survive message rewording and changes in the configured or matching principals. Findings for the same entry in one statement merge into one finding listing every matched principal, at the highest severity, worded by the most severe matching requirement (the first in config order on a tie); entries differing in anything but `severity`, `description`, `example` or `message` (e.g. `expected_value` or `operator`) are each reported, and an `any_of` set is one entry whatever its order or duplicates. A requirement at severity `none` neither adds its principals to nor raises the severity of a merged finding. Ids are independent of the matched principals and severity, so an ignore also covers a later escalation of the same statement and condition entry, such as a higher-severity requirement matching a newly added principal; the one exception is the public wildcard principal `"*"`, whose presence among the matched principals gives a different id, so ignoring a non-public finding does not hide it once a change adds `Principal: "*"`. A malformed `required_conditions` group or entry message names its group (e.g. `required_conditions.any_of`), and the same bad value in two groups is reported once per group. Config-problem ids of `principal_validation` and `action_condition_enforcement` depend on the problem text and the offending entry as written, whatever its key order (so malformed entries differing only in `severity`, `description`, `example` or `message`, and entries sharing one invalid `severity`, are each reported), change if that text is reworded, and are also assigned and deduplicated for policies whose statements never reach the condition rules. Ids of these findings change, so re-ignore them if needed. ([#240])
- Give `action_condition_enforcement` requirement findings (`missing_required_condition`, `missing_required_condition_any_of`, `forbidden_condition_present`) a `finding_key` digest of the violated rule, ignoring `severity`, `description`, `example` and `message`, so two rules on one statement, action and condition key (e.g. `iam:PassedToService` expected `ec2` vs `lambda`) no longer share an id. Ids of every such finding change once, including single-rule findings, so re-ignore them if needed. ([#240])
- Give distinct finding ids to `blocked_principal` and `unauthorized_principal` findings for different principals of one statement. Ids of every `blocked_principal` and `unauthorized_principal` finding change, including single-principal statements, so re-ignore them if needed. ([#240])
- Name the requirement's principals in `principal_condition_requirements` config-problem messages, and report identical problems and a leaf shared by nested `all_of` groups once, at its highest severity. ([#240])
- Correct the advanced-checks guide: a list-form condition and the same condition under `all_of` are one entry and reported once, and malformed `required_conditions` are reported only for a policy with a statement naming one of the requirement's actions. ([#240])
- Count a single-entry mapping-form `actions.all_of` in `action_condition_enforcement`'s enforced actions, so `sensitive_action` no longer duplicates its findings. ([#240])
- Set `condition_key` on `principal_validation` findings for a single condition key (not on `any_of` or nested `all_of` findings, so ignore rules see only real keys) so findings for different keys on one statement get distinct finding ids; ignoring one no longer ignores the others. Ids of these findings change, so re-ignore them if needed. ([#240])
- Quote each principal once in `principal_validation` `any_of` and `none_of` messages, and show nested `all_of` leaf descriptions and expected values, at any depth, in `any_of` suggestions. ([#240])
- Let a mapping-form `actions` (`any_of` or a single-entry `all_of`) replace the default requirement for the same action under `merge_strategy: per_action_override`, instead of applying both. ([#240])
- Render a nested `all_of` group in `principal_validation` `any_of` and `none_of` messages as ``(`aws:SourceIp` + `aws:SourceVpc`)``, quoting each key, instead of one backticked string with literal `+` signs. ([#240])
- Report a non-mapping entry under `required_conditions.any_of` (e.g. a bare condition key string) or a nested `all_of` that is not a non-empty list of condition entries as `invalid_condition_requirement` instead of crashing `action_condition_enforcement` and losing its findings for the policy. A malformed `any_of` entry is now left out of the evaluation and of the missing-condition message, as in `all_of` and `none_of`. ([#240])
- Report a `required_conditions` that is neither a list nor a mapping, or an `all_of`/`any_of`/`none_of` group that is not a list, as `invalid_condition_requirement` instead of crashing `action_condition_enforcement`. A null group (an empty YAML key) still counts as empty. Every malformed-config finding of this check is reported once per policy (`statement_index: -1`), and only for a policy with a statement (`Allow` or `Deny`) that names one of the requirement's actions. A shape, entry, `severity` or malformed `if` branch problem is no longer hidden by the requirement's own `ignore_patterns`. ([#240])
- Ignore an empty top-level `required_conditions` (null, `[]`, `{}` or a mapping whose groups are all empty) beside `if` instead of reporting the requirement as having a malformed `if` branch. ([#240])
- Keep the `example` of a nested `all_of` entry on each of its missing-key findings; it was dropped when the entry was split per key. A leaf's null `severity` or `example` no longer overrides the enclosing entry's. ([#240])
- Keep the `example` and `description` of a nested `all_of` entry inside `any_of` in its finding. ([#240])
- Name a malformed top-level `required_conditions` beside `if` as such, instead of reporting it as a malformed `if` branch. ([#240])
- Enforce an `action_condition_enforcement` requirement whose `actions` is a single string (`actions: "iam:PassRole"`). It matched no statement, while `sensitive_action` still deferred to it, so neither check reported the action. ([#240])
- Report a condition entry whose `condition_key` or `operator` is not a string as `invalid_condition_requirement` instead of crashing `action_condition_enforcement` and losing its findings for the policy. ([#240])
- Report a key in a `required_conditions` mapping other than `all_of`, `any_of` or `none_of` (e.g. a misspelled `allof`) as `invalid_condition_requirement` instead of silently enforcing nothing for it. ([#240])
- Treat a `required_conditions` mapping whose groups are all empty or null as detection-only (`action_detected`) instead of silently enforcing nothing while `sensitive_action` defers to it, and report `action_detected` once per matching statement with that statement's actions, in the statement's own order, instead of only on the first. Give `action_detected` a rule-based finding id over the requirement's actions (any order or case), `action_patterns` and group, so two detection rules no longer share an id and the same rule in two requirements is reported once at its highest severity. ([#240])
- Ignore `none_of` conditions on a `Deny` statement in an `if` branch, as documented; a `Deny` carrying a forbidden condition was reported as `forbidden_condition_present`. ([#240])
- Report a `Deny`-only `if` branch whose only condition group is `none_of`, or any `Deny`-only branch of a requirement whose only `actions` group is `none_of`, as `invalid_condition_requirement`; it could never fire and was silently ignored. ([#240])
- Replace a default requirement under `merge_strategy: per_action_override` when the user rule writes `actions` as a single string; both rules applied. ([#240])
- Give `forbidden_action` findings a rule-based finding id over the forbidden action set (in any order), so two requirements forbidding different sets no longer share an id, and the same set in two requirements is reported once at its highest severity; the id ignores the `none_of` config order and action case, and includes the requirement's `action_patterns` so two findings matching different actions never share an id. ([#240])
- Report a non-string `principals` entry of a `principal_validation` condition requirement only when the requirement matches an evaluated statement, like its other config problems; a requirement with no string `principals` entry (e.g. an unquoted account id) can never match and is always reported. ([#240])
- Report a condition entry or `if` branch with an invalid `severity` as `invalid_condition_requirement` instead of crashing `action_condition_enforcement`, and still enforce it at the fallback severity. A null `severity` on an entry or `if` branch falls back to the requirement's severity. ([#240])
- Name each missing condition key of an `all_of` nested in a list, `all_of` or `none_of` group, instead of `unknown`. ([#240])
- Name every condition key of an `all_of` nested more than one level inside `any_of` in the missing-condition message and suggestion, instead of `unknown`. ([#240])
- Report an invalid requirement-level `severity` in `action_condition_requirements` (e.g. `severity: hgih`) as `invalid_condition_requirement` and fall back to the check severity, instead of returning only a `check_execution_error` for the policy. ([#240])
- Stop `sensitive_action` deferring to an `action_condition_enforcement` requirement (or `if` branch) whose `required_conditions` holds only `none_of`. It enforces no condition, so an unconditional grant of the action was reported by neither check. ([#240])
- Match a policy-wide `actions: {all_of: [...]}` requirement against an `Allow` + `NotAction` statement that grants all of those actions; a plain `actions: [...]` list already matched it. ([#240])
- Report a non-mapping entry in `principal_condition_requirements[].required_conditions` (list form, `all_of`, `any_of` or `none_of`; e.g. a bare `- aws:SourceArn`), a group that is not a list, or a `required_conditions` that is neither a list nor a mapping as `invalid_condition_requirement` and skip it, instead of returning only a `check_execution_error` for `principal_validation`. ([#240])
- Treat a null requirement-level `severity` in `action_condition_requirements` as unset instead of returning only a `check_execution_error` for the policy. ([#240])
- Report a missing condition once when the same entry is required both by a top-level `required_conditions` list and by an `if` branch's `all_of`; it was reported twice on the statement. ([#240])
- Let an invalid `severity` (e.g. `Low`) on a leaf of a nested `all_of` in `principal_condition_requirements` fall back to the enclosing entry's severity instead of the check default. ([#240])
- Leave the `Statement Index` cell of a policy-level finding empty in CSV output instead of writing `0`. ([#240])
- Render HTML report findings on the first statement under `Statement 1` instead of `Global`. ([#240])
- Treat a null group in a policy-wide `actions` mapping (e.g. `all_of:` left empty) as empty instead of crashing `action_condition_enforcement`. ([#240])
- Report a `principal_condition_requirements` entry without a string `condition_key`, or a `required_conditions` key other than `all_of`/`any_of`/`none_of`, as `invalid_condition_requirement` and never treat it as satisfied; a keyless entry satisfied `any_of` unconditionally. A nested `all_of` entry now requires every condition in it. ([#240])
- Stop `sensitive_action` deferring to an `action_condition_enforcement` requirement (or `if` branch) with no well-formed condition entry (e.g. `required_conditions: {allof: [...]}` or only keyless entries). It enforces nothing, so the action was reported by neither check. ([#240])
- Report a `principal_condition_requirements` entry whose `operator` is not a string as `invalid_condition_requirement` instead of crashing `principal_validation` when the statement has a `Condition`. ([#240])
- Fall back to the enclosing or check severity for a null, empty or invalid `severity` in `principal_condition_requirements` (requirement or entry) instead of crashing `principal_validation`. ([#240])
- Keep the `severity`, `description`, `example` and `message` of a nested `all_of` entry in `principal_condition_requirements` on each of its findings; a child's own non-null value wins. ([#240])
- Describe a malformed nested `all_of` entry in `action_condition_enforcement` as such, instead of suggesting to nest it under `all_of`, and name a non-list group as `required_conditions.<group>`. ([#240])
- Label a policy-level finding (`statement_index: -1`) `Policy-level` in the default console output instead of `Statement 0`, as the `enhanced` format does. ([#240])
- Report an `action_condition_requirements` `actions` mapping key other than `all_of`/`any_of`/`none_of` (e.g. `allof`), a non-list group (e.g. `all_of: "iam:PassRole"`) or an `actions` that is neither a string, list nor mapping as `invalid_condition_requirement` instead of silently enforcing nothing. It is reported when a statement names an action listed anywhere in the mapping, or for every policy when it lists none. ([#240])
- Render an explicit `operator: null` as `StringEquals` in the generated example of `action_condition_enforcement` and `principal_validation` findings, instead of `None`. ([#240])
- Report a missing condition once when the same entry is required by a top-level `required_conditions` (inheriting a nested `all_of`'s `example`) and by an `if` branch; `example` no longer distinguishes otherwise-identical rules. ([#240])
- Use a `principal_condition_requirements` `none_of` entry's own `severity` for its `forbidden_principal_condition` finding instead of the requirement's. ([#240])
- Report an invalid `severity` (e.g. `Critical`, `hgih`) on a `principal_condition_requirements` requirement or entry (including nested `all_of` entries) as `invalid_condition_requirement` instead of silently falling back; the finding still uses the fallback severity. ([#240])
- Compute the actions `action_condition_enforcement` enforces once per config in `sensitive_action`, instead of once per unconditioned sensitive statement. ([#240])
- Report a non-string element in an `action_condition_requirements` `actions` list or `all_of`/`any_of`/`none_of` group (e.g. `actions: [null]`) as `invalid_condition_requirement` and enforce the remaining actions, instead of crashing `action_condition_enforcement` (also under `merge_strategy: per_action_override`) and losing its findings for the policy. ([#240])
- Report a condition entry carrying both a non-null `condition_key` and `all_of` as `invalid_condition_requirement` in `action_condition_enforcement` and `principal_validation`; the `condition_key` was silently dropped. A null `condition_key` beside `all_of` counts as unset and the `all_of` is enforced; a null `all_of` beside `condition_key` counts as unset and the key is enforced. ([#240])
- Report the config problems of an `action_condition_enforcement` requirement that has only `action_patterns` for a policy granting `Action: "*"`; they were hidden although `*` grants the matched actions. ([#240])
- Report a missing condition once when a flat entry (with or without a null key such as `expected_value: null`) and the same entry inside a nested `all_of` apply to one statement, in any requirement; null keys no longer distinguish otherwise-identical rules. A requirement without `if` reported it twice. ([#240])
- Report an identical `invalid_condition_requirement` once per policy in `action_condition_enforcement` (e.g. `actions: [iam:PassRole, null, null]` or a repeated malformed condition entry); it was reported once per occurrence. ([#240])
- Report every non-string element of an `action_condition_requirements` `actions` list or group, one `invalid_condition_requirement` each, instead of only the first. ([#240])
- Report a falsy scalar `required_conditions` (`false`, `0`, `""`) as `invalid_condition_requirement` in `action_condition_enforcement` and `principal_validation` instead of treating it as empty (detection-only or skipped). Only null, `[]`, `{}` and a mapping whose groups are all empty or null count as empty. ([#240])
- Word a malformed top-level `required_conditions` in `action_condition_enforcement` the same way as the same problem in an `if` branch. ([#240])
- Report an invalid requirement-level `severity` in `principal_condition_requirements` once per policy (`statement_index: -1`) instead of once per matching statement, and only when its principals match a statement `principal_validation` evaluates for condition requirements (not a blocked principal or a `Service: "*"` statement). ([#240])
- Match a `principal_condition_requirements` entry whose `principals` is a single string (`principals: "arn:aws:iam::123456789012:root"`); it was compared character by character and matched nothing. A `principals` that is neither a string nor a list is reported once per policy as `invalid_condition_requirement`. ([#240])
- Report a non-string entry in `principal_validation`'s `blocked_principals`, `allowed_principals`, `allowed_service_principals` or a `principal_condition_requirements` entry's `principals` (e.g. an unquoted YAML account id) once per policy as `invalid_condition_requirement` and ignore it, instead of crashing the check. Entries are never converted with `str()`, which would drop an account id's leading zeros. ([#240])
- Report a `principal_condition_requirements` value that is not a list, or an entry in it that is not a mapping, once per policy as `invalid_condition_requirement` and skip it, instead of crashing `principal_validation`. ([#240])
- Report a `requirements`, `policy_level_requirements` or `action_condition_requirements` value that is not a list, or an entry in one that is not a mapping (e.g. `- "iam:PassRole"`), once per policy as `invalid_condition_requirement` and skip it, instead of crashing `action_condition_enforcement` and `sensitive_action`. ([#240])
- Keep `principal_validation`'s `allowed_principals` allow-list in force when it is configured but holds no string entry (e.g. `allowed_principals: [111111111111]`); it was disabled, so every principal was allowed. Such a list now allows no principal, and an `allowed_service_principals` with no string entry allows no service principal. ([#240])
- Stop `sensitive_action` from reporting an action that an `action_condition_enforcement` requirement with `actions: {any_of: [...]}` already enforces; only list-form `actions` were deduplicated, so one statement got both findings. ([#240])
- Treat a null `allowed_service_principals` (an empty YAML key) as unset, keeping the default `aws:*`; it was read as an empty allowlist, so every service principal was reported as unauthorized. ([#240])
- Report a `blocked_principals`, `allowed_principals` or `allowed_service_principals` value that is neither a string nor a list (e.g. an unquoted `blocked_principals: 123456789012`) once per policy as `invalid_condition_requirement`; it was silently ignored. ([#240])
- Ignore a non-string value in a policy's `Principal` or `NotPrincipal` (e.g. `"AWS": [123456789012]`) instead of crashing `principal_validation` and losing its findings for the policy. ([#240])
- List the actions of a policy-wide `any_of` / `all_of` / `none_of` finding in the statement's own `Action` order (alphabetical for `NotAction`), with findings and their statement references in statement order, instead of a run-, config- or neighbour-dependent order, and report a list-form requirement and a group requirement over the same actions once. ([#240])
- Report an `action_condition_enforcement` requirement whose only `action_patterns` are invalid regexes as `invalid_condition_requirement` instead of silently skipping it, and keep reporting an invalid pattern beside valid ones only for policies the requirement matches. ([#240])
- Report an empty, non-string or invalid-regex `filepath` / `filepath_regex` in a requirement's `ignore_patterns` as `invalid_condition_requirement` and ignore nothing with that entry, instead of crashing the check or still suppressing findings with it; list values stay supported. ([#240])
- Drop a requirement for a file only when an `ignore_patterns` entry holding `filepath` / `filepath_regex` and otherwise only `reason`, `description` or `comment` matches it on every filepath key, case-insensitively, as the finding filter does, instead of on any one key, case-sensitively, or when the entry also names an `action` or a mistyped key. ([#240])
- Skip `reason`, `description` and `comment` when matching `ignore_patterns` entries; an entry carrying one, like the README example, ignored nothing. ([#240])
- Treat an empty-string `ignore_patterns` regex value (`action: ""`, `resource: [""]`, …) as matching nothing instead of everything. ([#240])
- Report the same invalid `if`-branch `severity` in two pattern-only requirements once per requirement, keep config-problem finding ids, malformed `if` branches included, stable across unrelated requirement edits, and name only a requirement's valid `action_patterns` in its config-problem messages. ([#240])
- Count an `action_condition_enforcement` requirement whose `ignore_patterns` entries are all `{}` or annotation-only as enforced for `sensitive_action` dedup; such entries ignore nothing, yet both checks reported the action. ([#240])
- Say that an invalid `action_condition_enforcement` action, pattern or ignore entry is ignored, naming its `action_patterns` when it has no actions, and report the same bad entry once per pattern-only requirement; the finding claimed the requirement enforced nothing even when the rest still applied, and identical entries in different pattern-only requirements were reported once. ([#240])
- Report a regex whose repetition count overflows (`a{99999999999}`) in `action_condition_enforcement` patterns or global `ignore_patterns` as invalid instead of crashing. ([#240])
- Make an empty `{}` global `ignore_patterns` entry ignore nothing; it suppressed every finding. ([#240])
- Match `action_condition_enforcement` `action_patterns` case-insensitively on every path, not only for expanded service actions. ([#240])

[#240]: https://github.com/boogy/iam-policy-validator/pull/240

## [1.32.0] - 2026-10-29

### Changed

- **Breaking:** `query action --name` with one exact action now outputs the prefixed name in `.action` (`s3:GetObject`, was `GetObject`), like every other query mode. ([#232])
- `query action` and `query condition` output include `description` only when the AWS data has one, instead of always printing `N/A`. ([#232])
- Load AWS global condition keys from the AWS Service Reference (`global-condition-keys.json`) instead of a hardcoded list. Lookup order is offline directory, disk cache, API, stale cache, then the bundled list; `sync-services` also downloads the file. ([#232])
- Treat `aws:RequestTag/*` and `aws:ResourceTag/*` as global condition keys, as AWS lists them. Using one on an action that does not document it is now reported with the global-key warning instead of an error. ([#232])
- Accept every type AWS lists for a condition key in `condition_type_mismatch` (e.g. `aws:EpochTime` as `Numeric` or `Date`), instead of the first type only. ([#232])
- Reuse a cached service definition past its TTL while the service's `modified` timestamp in the AWS Service Reference shows it unchanged. ([#232])
- Apply `--access-level` and `--resource-type` to `iam-validator query action --name` exact and wildcard queries; they were ignored unless listing a whole service. ([#232])
- Move usage examples out of every command's `-h` output into `--examples`; `-h` now ends with a one-line pointer. ([#232])
- Run the GitHub Action on Python 3.15 (was 3.13). ([#232])
- Refresh locked dependencies, including boto3 and botocore 1.43.122, Pydantic 2.14.2, FastMCP 4.1.4 and ruff 0.17.3; minimum supported versions are unchanged. ([#232])

### Added

- Support Python 3.15, now tested in CI. ([#232])
- Add `iam-validator query global-condition` to list global condition keys, filter them by `--type`, or look one up by `--name`. Tag keys resolve to their `${TagKey}` template from the bare prefix (`aws:ResourceTag`), the template name, or a concrete key (`aws:ResourceTag/team`). A `--name` with `*` or `?` lists every matching key, case-insensitively (`--name 'aws:Re*'`); the SDK takes it as `query_global_condition_keys(pattern=...)`. ([#232])
- Add `--data-plane` and `--control-plane` filters and the `--show-data-plane` field to `iam-validator query action`, based on AWS's `IsDataPlane` annotation. Unclassified actions match neither filter. ([#232])
- Show the AWS `ServiceName` and data-plane classification in `query` output, the SDK (`query_actions`, `query_action_details`) and the MCP `query` tool. ([#232])
- Add SDK functions `query_global_condition_keys()` and `query_global_condition_key()`, and a `data_plane` filter on `query_actions()`. ([#232])
- Add the `global_condition_keys` kind, plus `data_plane` and `key_type` parameters, to the MCP `query` tool. ([#232])
- Add `--examples` to every command to print its usage examples and exit, without requiring the command's other arguments (e.g. `iam-validator validate --examples`). ([#232])
- Add `iam-validator query examples [TOPIC]` to print query examples for one topic. ([#232])
- Add output field filters: `--show-service-name` on `query action`, `--show-types` on `query condition`, and `--show-types`, `--show-description` and `--show-doc-url` on `query global-condition`. ([#232])
- Complete the new `query` subcommands and options in the bash and zsh completion scripts. ([#232])
- Document `query global-condition`, the data-plane filters, `--show-*` field filters and `query examples` in the Claude Code skill, and bump the plugin version to 1.32.0 so installs pick it up. ([#232])

[#232]: https://github.com/boogy/iam-policy-validator/pull/232

## [1.31.4] - 2026-10-23

### Changed

- Refresh locked dependencies, including boto3 and botocore 1.43.118 and ruff 0.17.2; minimum supported versions are unchanged. ([#224])

### Fixed

- Clarify the `condition_type_mismatch` finding for a non-boolean `Null` value: it now names the condition key, the operator and each invalid value, and points to a `String*` operator, so the key is no longer read as boolean. ([#223])

[#224]: https://github.com/boogy/iam-policy-validator/pull/224
[#223]: https://github.com/boogy/iam-policy-validator/pull/223

## [1.31.3] - 2026-10-21

### Changed

- Update boto3 and botocore to 1.43.116, raising their minimum supported versions. ([#221])
- Update the optional MCP stack to FastMCP 4.1.3, raising its minimum supported version. ([#221])
- Refresh locked transitive dependencies across all optional extras while retaining Python 3.10 compatibility. ([#221])

[#221]: https://github.com/boogy/iam-policy-validator/pull/221

## [1.31.2] - 2026-10-13

### Changed

- Update boto3 and botocore to 1.43.113 and Pydantic to 2.14.1, raising their minimum supported versions. ([#209])
- Update the optional MCP stack to FastMCP 4.1.0, MCP types 2.3.0 and Uvicorn 0.54.0, preserving the existing major-version bounds. ([#209])
- Refresh locked transitive dependencies across all optional extras while retaining Python 3.10 compatibility. ([#209])

### Fixed

- Report MCP validation request timeouts as tool errors on Python 3.10. ([#209])

[#209]: https://github.com/boogy/iam-policy-validator/pull/209

## [1.31.1] - 2026-09-25

_Upgrading: the `v1.31.0` tag and GitHub release were created on the commit before the 1.31.0 changes were merged, so they carry the 1.30.1 code, and 1.31.0 was never published to PyPI. 1.31.1 is the first release that contains the changes listed under [1.31.0] below — upgrade from 1.30.1 straight to 1.31.1 and read the 1.31.0 upgrading notes._

### Fixed

- Fail the release workflow when the tag does not match `__version__` in the tagged code, so a tag on a stale commit can no longer publish a release carrying another version's artifacts ([#203])

[#203]: https://github.com/boogy/iam-policy-validator/pull/203

## [1.31.0] - 2026-09-25

_Upgrading: a policy file that fails to parse now fails the run (every other file is still validated and reported); a config file with invalid `settings` or an invalid check `severity`/`enabled` now stops the run with an error instead of being misread; `wildcard_action` defaults to `high`. If your config sets `sensitive_action.severity`, it now applies to every category — remove it to keep the built-in per-category severities._

### Changed

- **Breaking:** Fail the run when a policy file cannot be parsed, reporting each such file as a failed result with one `policy_parse_error` finding (severity `error`) in every output format, the PR summary and review, and the job summary, while still validating every other file; previously parse errors never affected the exit code, and streaming mode (on under `CI`, including the GitHub Action) dropped them from the report ([#202])
- **Breaking:** Validate `settings` and each built-in check's `severity`/`enabled` when loading a config file, stopping with an error that names the problem; accept a scalar `fail_on_severity`/`hide_severities` as a one-item list (a bare string made the fail test a substring match, so `error` findings stopped failing the run) ([#202])
- **Breaking:** Let `sensitive_action.severity` override the built-in per-category severities, with precedence `category_severities` entry → `severity` → built-in category severity; previously the shipped `category_severities` always won ([#202])
- Cap the built-in `sensitive_action` severity at `medium` for `data_access` and `credential_exposure` actions when every `Resource` is a specific ARN, so a least-privilege read such as `dynamodb:GetItem` on one table no longer fails the default gate; configure with `scoped_resource_severities` (`{}` disables) ([#202])
- Raise the `wildcard_action` default severity from `medium` to `high`, so granting every action never ranks below `service_wildcard`'s `s3:*` ([#202])
- Remove `dynamodb:Get*`, `lambda:Get*`, `logs:Get*` and `logs:Filter*` from the default `wildcard_resource.allowed_wildcards`, since they read resource contents that `sensitive_action` flags as data access ([#202])
- Stop `not_action_not_resource` reporting an `Allow` with `NotAction`/`NotResource` as a grant in SCPs and RCPs, where an `Allow` never grants access; its `Deny` findings still apply ([#202])
- Show every severity on its own row in the PR summary's Issue Breakdown (Error, Critical, High, Warning, Medium, Low, Info, most severe first, with the inline review comments' emoji) instead of merging `medium` into Warnings and `low` into Info; list every severity in the `markdown` format too ([#202])
- Report a config file error as a plain CLI error instead of an "Unexpected error" traceback ([#202])

### Added

- Add `severity_counts` to the JSON report: the number of findings per severity, every level present (0 when absent), most severe first — the same numbers the PR summary shows ([#202])
- Add the CLI's options to the SDK: `validate_file`, `validate_directory`, `validate_json`, `validator()` and `validator_from_config()` accept `config`, `custom_checks_dir`, `aws_services_dir` and `allow_config_custom_checks`, and `validator_from_config()` also takes a loaded `ValidatorConfig` ([#202])
- Add `validate_policies(..., fetcher=...)` to reuse an open `AWSServiceFetcher` ([#202])
- Add the `PolicyCheck.filter_for_policy_type()` hook for checks whose findings are only partly type-specific ([#202])

### Fixed

- Fix `iam-validator validate --stdin` crashing; stdin is now parsed like a file (size and depth guards, structural checks) and works in streaming/CI mode ([#202])
- Fix the SDK's `validate_json()` skipping every `policy_structure` check (invalid `Effect`, missing `Version`, unknown fields, `Action` with `NotAction`) because the raw document was not passed on ([#202])
- Fix the SDK silently dropping files that fail to parse; `validate_file()`, `validate_directory()` and `quick_validate()` now report them as failed results ([#202])
- Fix the MCP server's `validate_policies` `path`/`glob` input silently skipping files that fail to parse; each is now returned as a failed result with a `policy_parse_error` finding while the other files are still validated ([#202])
- Fix `ValidationContext` ignoring its shared fetcher and reloading the config and rebuilding the registry on every call; it now loads once, reuses its fetcher, accepts `policy_type`/`recursive`, and renders `json`/`markdown` like the CLI ([#202])
- Fix `action_condition_enforcement.policy_level_requirements` being ignored whenever `requirements` was set, which the shipped defaults always do ([#202])
- Fix an explicitly targeted over-size file being skipped silently in streaming mode instead of failing the run as in batch mode ([#202])
- Fix the README's SCP size limit (10,240 bytes), its SDK examples, and trust-policy validation being described as opt-in ([#202])

[#202]: https://github.com/boogy/iam-policy-validator/pull/202

## [1.30.1] - 2026-09-25

_Upgrading: fixed checks may report new findings, some at error or critical severity (`condition_key_validation`, `sensitive_action`, `action_condition_enforcement`), and two issue types were renamed (`ineffective_deny_carve_out` → `literal_wildcard_deny_carve_out` for literal-operator carve-outs, `not_action_allow_no_condition` → `not_action_allow_ineffective` for `NotAction: "*"`). Review CI results and update suppressions keyed on the old names._

### Changed

- Report a `Deny` with `Principal: "*"` whose literal-operator carve-out (`StringNotEquals`, `StringNotEqualsIgnoreCase`) is `*` as `literal_wildcard_deny_carve_out` (the `*` exempts nobody) instead of `ineffective_deny_carve_out` (denies nothing); the finding says the `Deny` applies to every principal only when the statement's `Principal` (or its `AWS` entry) is `*` and nothing else can exempt one ([#201])
- Report an `Allow` with `NotAction: "*"` as `not_action_allow_ineffective` (low: grants nothing) instead of near-administrator access ([#201])

### Fixed

- Fix false type-mismatch errors on `ArrayOfARN`, `ArrayOfBool` and other `ArrayOf<T>` condition keys, such as `ArnLike` on `dynamodb:FisTargetArns` ([#201])
- Fix `sensitive_action` treating a condition only on `aws:SecureTransport` or `aws:RequestedRegion` as restricting the grant ([#201])
- Fix `policy_type_validation` reporting mixed-case service prefixes such as `S3:GetObject` as unsupported in resource control policies ([#201])
- Fix `set_operator_validation` accepting `Null: "true"` as the presence guard for a `ForAllValues` condition in an `Allow` ([#201])
- Fix resource ARNs with a wildcard partition segment, such as `arn:*:s3:::bucket/*`, being reported as invalid ([#201])
- Fix `action_condition_enforcement` ignoring `NotAction` statements, so e.g. `NotAction: s3:*` granted `iam:PassRole` without its required condition ([#201])
- Fix `principal_validation` skipping an `AWS: "*"` principal in blocked and allowed-principal checks when the same statement has `Service: "*"`, and skipping `Service: "*"` itself when `block_service_principal_wildcard` is off ([#201])
- Fix `condition_key_validation` accepting a condition key scoped to certain resource types, such as `s3:DataAccessPointAccount`, on resources of another type; this also newly rejects request keys AWS scopes to resource types, such as `aws:TagKeys` on `s3:GetObject` ([#201])

[#201]: https://github.com/boogy/iam-policy-validator/pull/201

## [1.30.0] - 2026-09-24

Breaking changes in this release affect MCP server users only (tools, resources, prompts and server flags). `iam-validator validate`/`analyze` and the other CLI commands, the SDK validation API and the GitHub Action are unaffected.

### Changed

- **Breaking:** Rebuild the MCP server around a declarative `build_server(settings)`, replacing the monolithic `mcp/server.py` and its module-level globals with a lifespan `ServerContext` and `ComponentSpec`-gated tools, resources and prompts, so a profile or transport restriction cannot be bypassed through an equivalent resource ([#196])
- **Breaking:** Consolidate the MCP tool surface from 33 tools to 6 — `validate_policies`, `query`, `describe_checks`, `get_config`, `set_config` and `analyze_policy` ([#196]):
  - `validate_policies` replaces `validate_policy`, `quick_validate`, `validate_policies_batch`, `validate_with_config`, `check_org_compliance` and `get_policy_summary`; it takes `policies`, `policy_type`, `detail` (`summary`/`findings`/`full`) and `format`, and returns `results` identical to the CLI's JSON output plus `config_digest`
  - `query` replaces `query_service_actions`, `query_action_details`, `query_actions_batch`, `query_condition_keys`, `query_arn_formats`, `check_actions_batch` and `expand_wildcard_action`, dispatched by `kind` (`service_actions`/`action_details`/`condition_keys`/`arn_formats`/`expand_wildcard`)
  - `describe_checks` replaces `get_issue_guidance` and `get_condition_requirements_for_action`, reporting each check's description, default severity, policy-type scope, resolved options and provenance
  - `get_config`/`set_config` replace the seven organization-config and custom-instructions tools and `get_active_profile`; `set_config` is local-mode only
  - `analyze_policy` replaces `aws_access_analyzer_validate`
- **Breaking:** Share one argparse layer between `iam-validator mcp` and `iam-validator-mcp`, so both accept the same flags, each mirrored by an `IAM_VALIDATOR_MCP_*` environment variable (flags win) ([#196])
- Rewrite the three MCP prompts to reference only `validate_policies` and `query` ([#196])
- Reuse the startup check registry across MCP calls, overlaying per-call or session config via `overlay_registry_config()` instead of re-importing custom checks and writing a temporary YAML file on every call ([#196])
- Require `fastmcp>=4.0,<5` for the `mcp` extra (was `>=3.2,<5`), and add `uvicorn[standard]` and `mcp-types` ([#196])

### Added

- Add a hosted MCP mode (`--mode hosted`) with an immutable config resolved once at startup; a missing or invalid config, or a custom check that fails to import, fails startup with a non-zero exit instead of falling back to defaults ([#196])
- Add MCP auth providers selected by `--auth`: `none`, static `token`, `jwt`, `azure`, `google`, `github`, `keycloak`, `auth0`, `workos` and `aws-gateway`; all secret material comes from `IAM_VALIDATOR_MCP_AUTH_*` environment variables or files they name, never CLI flags. Hosted mode requires an explicit `--auth` choice ([#196])
- Add per-component scope gating: a caller lacking a tool's, resource's or prompt's scope does not see it listed ([#196])
- Add MCP request limits `--max-policies`, `--max-policy-bytes`, `--max-request-bytes` and `--request-timeout-s`, enforced before validation, plus `--max-response-bytes`, which degrades `detail` toward `summary` and marks the response `truncated` ([#196])
- Add `--allowed-regions` and `--analyze-rate-limit` to bound `analyze_policy`'s AWS calls (default: the server's own region, 10 calls/minute per worker) ([#196])
- Add a structured JSON audit record per hosted-mode tool call on the `iam_validator.mcp.audit` logger, carrying subject, scopes, `config_digest`, policy count, duration, outcome and severity counts — never policy content or finding messages ([#196])
- Add `config_digest`, a stable SHA-256 over the resolved config and the registry's `(check_id, source, enabled, severity)` tuples, reported by `get_config` and every `validate_policies` response ([#196])
- Add `iam_validator.mcp.asgi.create_app()`, a production ASGI app with unauthenticated `/health` and `/ready` routes, and a non-root `Dockerfile` with AWS service data baked in ([#196])
- Add an AWS Lambda entry point (`iam_validator.mcp.awslambda`, `lambda` extra, `docker build --target lambda`) for Function URL or API Gateway deployments ([#196])
- Add `iam_validator.core.policy_checks.build_registry()`, extracted from `validate_policies()` and exported as `iam_validator.sdk.build_registry`, to build a configured check registry once for reuse ([#196])
- Add a `registry=` keyword to `validate_policies()` that validates with a prebuilt registry; the default `None` keeps the previous behavior ([#196])
- Add `source=` to `CheckRegistry.register()` and `CheckRegistry.get_source()`, recording whether a check is built-in, from an entry point, a config module or directory discovery ([#196])
- Add `iam_validator.core.policy_checks.overlay_registry_config()`, which builds a new registry reusing an existing registry's check instances under a different config ([#196])
- Add `docs/integrations/mcp-hosting.md` and `docs/integrations/mcp-lambda.md`, and rewrite `docs/integrations/mcp-server.md` for the new surface ([#196])

### Removed

- **Breaking:** Remove the MCP policy-generation surface: the `explain_policy`, `compare_policies`, `fix_policy_issues`, `generate_policy_from_template`, `build_minimal_policy`, `suggest_actions`, `build_arn`, `check_sensitive_actions` and `get_required_conditions` tools, the 15 built-in templates, the `iam://templates` and `iam://workflow-examples` resources, and the `no-generation` profile ([#196])
- **Breaking:** Remove the `sse` MCP transport; `--transport` accepts `stdio` or `http`, since MCP revision 2026-07-28 defines only stdio and Streamable HTTP ([#196])
- **Breaking:** Remove `iam-validator mcp`'s `--verbose`/`-v` flag; use the global `--log-level` flag ([#196])
- **Breaking:** Remove `iam_validator.mcp.session_config` (`SessionConfigManager`, `CustomInstructionsManager`), `iam_validator.mcp.server` (including `apply_profile()`/`set_active_profile()` and the module-level `mcp` instance) and `merge_conditions` from `iam_validator.mcp` ([#196])

### Fixed

- Fix MCP `tools/list` failing with `-32603 "Handler returned an invalid result"` because the `query` tool's output schema lacked a top-level object type; `build_server()` now validates every tool's output schema against each known protocol version ([#196])
- Fix the MCP check catalog (`iam://checks`, `describe_checks`) reporting stock defaults instead of the active config's check settings ([#196])
- Fix both MCP entry points printing a raw traceback on a bad `--config`; they now name the problem and exit non-zero ([#196])
- Fix the AWS service fetcher's HTTP client leaking when startup prewarming fails ([#196])
- Fail hosted MCP startup when a configured `cache_directory` is not writable, instead of logging a warning on every cache write ([#196])
- Fix bash completion offering MCP tool profiles for `analyze --profile`, which takes an AWS profile name ([#196])
- Fix shell completions missing `mcp --auth aws-gateway`, `analyze --config`/`-c` and, in zsh, `validate --allow-config-custom-checks` ([#196])

[#196]: https://github.com/boogy/iam-policy-validator/pull/196

## [1.29.0] - 2026-09-17

### Fixed

- `sensitive_action` flags a single sensitive action again. The built-in privilege-escalation combos populated the `sensitive_actions` config key, which made the key truthy and permanently suppressed the 490-action per-statement list; the combos now live in `DEFAULT_PRIVILEGE_ESCALATION_COMBOS` and `sensitive_actions` is a user-only key.
- `sensitive_action`'s `merge_strategy: append`, `user_only` and `defaults_only` behave as documented, instead of being overwritten by config deep-merge.
- Seven `iam:PassRole` cross-statement privilege-escalation combos (six added in 1.22.0, one pre-existing) never fired: a default `sensitive_action.ignore_patterns` entry for `^iam:PassRole$` filtered the action out of `all_of` matching before it could match. They are now enabled and firing as originally documented in 1.22.0.
- Cross-statement `all_of` combos match actions case-insensitively, as AWS evaluates them, and no longer count two case variants of one action as satisfying two distinct requirements (a false positive).
- An invalid regex in `sensitive_action_patterns` is logged naming that setting instead of being silently skipped.
- `warn_on_global_condition_keys` no longer warns on always-present global keys such as `aws:RequestedRegion`. It previously told users to add `IfExists`, which then tripped `ifexists_on_always_present_key` telling them to remove it — advice no policy could satisfy.
- `Null` condition values are validated as booleans and flagged as `invalid_value_format` at `warning` when malformed (`"Null": {"aws:TagKeys": "yes"}`). The operator was skipped entirely, so any value passed.
- `NotPrincipal` no longer satisfies the `Principal` requirement in a trust policy, and is now reported as `invalid_not_principal` (error) in trust and identity policies — IAM rejects `NotPrincipal` in a role trust policy and identity policies have no principal element at all. Resource policies are unchanged.
- `blocked_principals` now wins over `allowed_service_principals`. A service principal listed in both was allowed, so a blocklist entry could not override the allowlist.
- The RCP supported-service list covers all 62 services AWS documents (was 26, verified 2026-09-17), so RCPs targeting services such as CloudFront, WAFv2 and OpenSearch are no longer reported as unsupported.
- A missing `Version` is an error only for SCPs and RCPs, which require `"2012-10-17"`; other policy types get a warning. AWS defaults the version when it is omitted, so an error overstated the problem.
- `wildcard_resource` no longer skips list-level actions that support resource-level permissions (e.g. `kms:ListGrants`, `sns:ListSubscriptionsByTopic`, `codecommit:ListBranches`) on `Resource: "*"`. The curated `allowed_wildcards` defaults (`s3:List*`, `iam:List*`) still cover most existing configs.
- Negated operators and lone `Null` conditions no longer lower a `wildcard_resource` finding's severity, since they exclude or test a value rather than scope access to one. New opt-in `restrictive_only=` keyword on the SDK's `extract_condition_keys_from_statement` (default unchanged).
- `wildcard_resource`'s severity-adjustment reason is appended to a custom `message` instead of being hidden when one is configured; the redundant static default `message` was removed.
- `blocked_principals` and `allowed_principals` match a bare account id and that account's root ARN interchangeably. AWS treats `123456789012` and `arn:aws:iam::123456789012:root` as the same principal, so an entry written one way silently failed to match a policy written the other way — a denylist could be bypassed by spelling the account as an ARN. All eight partitions are covered.
- `principal_validation` reports blocked and unauthorized principals alongside a `{"Service": "*"}` finding instead of returning early on the service wildcard, which hid every other principal problem in the same statement. Condition requirements are still skipped there, since no condition makes `{"Service": "*"}` safe.
- `Deny` with `NotPrincipal: "*"` is reported as `ineffective_deny_carve_out`. `NotPrincipal` exempts the principals it lists, and `"*"` matches everyone, so nobody is left outside the carve-out and the statement denies nothing. The condition-spelled equivalent (`ArnNotEquals` on `aws:PrincipalArn: "*"`) was already flagged; the principal-spelled form produced no finding at all unless the user had separately configured `blocked_principals`.
- A role trust policy that contains `Resource` or `NotResource` is reported as `unexpected_resource` (error). The role being assumed is the resource, and AWS rejects such a trust policy with `MalformedPolicyDocument`; only the `Resource` + `NotResource` combination was previously caught.
- `mfa_condition_antipattern` detects its anti-patterns behind a set-operator prefix (`ForAnyValue:Bool`, `ForAllValues:Null`). The operator lookup required an exact match, so a prefixed operator bypassed all three checks. `IfExists` is still kept distinct: `Bool` and `BoolIfExists` differ semantically.
- `action_condition_enforcement` requirements naming an operator match a set-prefixed policy operator. A requirement naming a prefix still requires exactly that prefix — a multivalued key needs those set semantics — and `IfExists` never collapses into its base operator, since it stops guarding once the key is absent.
- `sid_uniqueness` no longer reports the alphanumeric charset for resource-based policies. The charset is an IAM-engine rule; resource policies are validated by the owning service, and AWS's own console-generated SQS and SNS policies ship Sids such as `__owner_statement`. Uniqueness is still enforced for every policy type.
- A condition value containing a `${...}` policy variable is no longer reported as a malformed ARN. Policy variables are resolved at request time, so the expansion decides ARN validity, not the literal.
- `action_condition_enforcement` honours `severity` overrides on `any_of` and `none_of` requirements, resolving condition-level, then requirement-level, then the check's severity. Only `all_of` respected them before, so shipped requirements declaring a severity were reported at the check default. A requirement that is itself malformed (naming no `condition_key`) is still reported at `error`: it enforces nothing, and its own declared severity must not downgrade that notice.
- `sensitive_action` deduplicates against `action_condition_enforcement` using IAM glob matching instead of exact string equality, so a requirement written as `iam:Pass*`, `iam:*` or in different case now suppresses the duplicate finding the way that check actually matches actions.
- `sensitive_action` deduplicates only against the requirements `action_condition_enforcement` will actually enforce, via the new `ActionConditionEnforcementCheck.enforced_actions()`. It read the raw `requirements` list, so a `merge_strategy` of `user_only`, `defaults_only` or `replace_all`, a matching `ignore_patterns` entry, or a disabled `action_condition_enforcement` all suppressed the privilege-escalation finding for an action that was then never checked by either check — `iam:PassRole` on `Resource: "*"` reported nothing at all. Requirements declared under `action_condition_requirements` now suppress the duplicate too, which they never did.
- `sensitive_action` no longer runs against SCPs and RCPs. It only inspects `Allow` statements, and in a boundary policy an `Allow` declines to restrict rather than granting access, so every unconditioned sensitive action in an SCP was reported as a `critical` privilege-escalation grant. It now carries the same `applies_to_policy_types` exclusion as the other five grant-shaped checks.
- `condition_key_validation` validates `aws:` global condition keys on statements that use `NotAction`. Such statements have no action to resolve per-action keys against, so the check returned silently and a plainly bogus key went unreported. Service-prefixed keys are still skipped (they may be valid for a covered action), as are the action-scoped `aws:RequestTag/*` and `aws:ResourceTag/*`; findings are `warning`, not the check's `error`, because no live AWS data backs this path.
- `rcp_best_practices` reports `rcp_carveout_missing_ifexists` when an organization-boundary `Deny` carves out AWS services with `Bool` rather than `BoolIfExists`. `aws:PrincipalIsAWSService` is absent from the request context on anonymous requests, and a non-`IfExists` operator cannot match an absent key, so the whole `Condition` evaluates false and unauthenticated callers fall outside the `Deny` while `StringNotEqualsIfExists aws:PrincipalOrgID` still matches them.
- Document the findings and public API this release introduces: `unexpected_resource` and the trust-policy `Resource` rule, `rcp_carveout_missing_ifexists`, the policy-type split in the `missing_version` severity, the `sid_uniqueness` charset rule and why it is skipped for resource policies, and `ActionConditionEnforcementCheck.enforced_actions()` as the supported way for a check to dedup against condition enforcement. The check reference still showed a missing `Version` as an unconditional error.

### Removed

- The `ifexists_weakens_deny` finding. It had the AWS semantics backwards: with `IfExists`, an absent key evaluates the condition as true, so a `Deny` still applies — removing `IfExists` as the finding suggested is what makes the `Deny` fail-open.
- The opt-in `suggest_deny_ifexists` option and its `ifexists_deny_suggestion` finding. A negated operator in a `Deny` already evaluates true on an absent key, so the suggested rewrite was a no-op. An existing config setting the option keeps loading — unknown option names are not rejected.

## [1.28.1] - 2026-09-14

### Fixed

- An SCP or RCP loaded from a `.json` file is measured as written, as 1.28.0 intended. The on-disk document was matched to the validated policy by model equality, which also compared the statement line numbers the loader records, so no file-loaded policy ever matched and every one fell back to the compact size — an RCP of 7,664 bytes as written passed the 5,120-byte limit from the CLI, the GitHub Action and `validate_file`, and the as-written `policy_size_type_ambiguous` warning never fired. The document is now compared with the raw parsed dict ([#187])
- A `policy_types:` entry with keys besides `pattern` and `type` (such as `description`) is kept. 1.28.0 rejected extra keys, so a config accepted by 1.27.x lost its glob mappings on upgrade and its SCPs were validated as identity policies, with only a log warning ([#187])
- `policy_size.policy_type` set to a value that is not a size-limit key (such as `SERVICE_CONTROL_POLICY` instead of `scp`) is ignored with a warning that suggests the key, instead of silently falling back to the managed-policy limit for every policy and disabling the `policy_size_type_ambiguous` check ([#188])
- An `organizations_measurement` other than `as_written` or `compact` warns and measures as written; a typo such as `Compact` silently did the same ([#188])
- A `policy_size_exceeded` finding on a policy whose type was inferred says when the document fits the SCP or RCP limit it looks like, and how to declare that type, instead of only advising to shrink it ([#188])
- The `policy_size_type_ambiguous` suggestion lists the per-file `policy_types:` mapping first and notes that `--policy-type` applies to every policy in the run; its message no longer says "as written" when the candidate size was measured compact ([#188])
- The as-written candidate read for an undeclared identity or resource policy is skipped when the file is too small to exceed the SCP or RCP limit ([#188])
- `iam-validator analyze` marks a policy invalid when a `--check-*` custom check fails, so the report counts and the "Validation Passed" headline match the exit code, including after `hide_severities` filtering ([#188])
- `iam-validator analyze --github-comment` posts under `settings.comment_tag` when `--comment-tag` is not given, as `validate` does, so a tagged run no longer overwrites another run's comment ([#188])
- A scalar `hide_severities: info` hides that severity; it was split into characters and hid nothing, in both `validate` and `analyze` ([#188])
- `off_diff_comment_mode: individual` keeps findings from files absent from the PR diff in the summary instead of posting comments GitHub rejects ([#188])

[#187]: https://github.com/boogy/iam-policy-validator/pull/187
[#188]: https://github.com/boogy/iam-policy-validator/pull/188

## [1.28.0] - 2026-09-14

Corrects `policy_size` against the current AWS quotas and closes two ways an oversized policy could pass validation and then fail on apply: whitespace was discounted for SCPs and RCPs, where AWS counts it on every deploy that is not a console save, and an undeclared RCP between the RCP and managed-policy limits produced no finding. The SCP limit, stale since AWS raised it in May 2026, also rejected SCPs that AWS accepts.

`hide_severities` also now means what it says everywhere: a hidden severity is gone from the run — including `analyze`, which never filtered its Access Analyzer findings. `analyze` now fails when a policy could not be analyzed or a `--check-*` custom check fails, and a `custom_checks:` module entry's `severity`, `description` and `config:` options are no longer discarded.

### Changed

- The SCP size limit is 10,240 bytes, up from 5,120. AWS [raised the quota on 2026-05-15](https://aws.amazon.com/about-aws/whats-new/2026/05/aws-organizations-increased-scp-quotas/) automatically for all organizations in the commercial, GovCloud (US) and China regions; the same announcement raised the per-node SCP attachment quota from 5 to 10, which this project does not check. The RCP limit is unchanged at 5,120 ([#183])
- **Breaking-ish (intended):** An SCP or RCP backed by a `.json` file is measured **as written**, not minified. IAM "doesn't count white space when calculating the size of a policy", but Organizations strips it only for console saves — "if you save the policy using an SDK operation or the AWS CLI, then the policy is saved exactly as you provided" — so a Terraform, CLI or SDK deploy counts the file's own formatting, and a 2-space indented policy is roughly 1.7x its compact size. The finding reports both sizes, so a pipeline that minifies before submitting (Terraform's `jsonencode`) can see it has headroom. IAM policies keep the compact measurement, and a policy validated from a dict, a YAML source or a `.json` file that does not parse to the validated policy falls back to it since there is no submitted document to measure. An indented RCP that passed before can now fail — for example, a 2-space indented RCP of 3,104 bytes compact is 5,300 bytes as written, over the 5,120 limit ([#183])
- `examples/configs/full-reference-config.yaml` no longer sets `policy_size.policy_type: managed`. Copying the reference config pinned every policy in the run to the managed limit and made `--policy-type` irrelevant to the size check ([#183])
- **Breaking-ish (intended):** The GitHub Action's `policy-type` input defaults to empty instead of `IDENTITY_POLICY`, so each file's type is resolved from the config's `policy_types:` globs and then content detection, as on the CLI. The old default passed `--policy-type IDENTITY_POLICY` on every run, which overrode `policy_types:` entirely and validated trust and resource policies as identity policies. Set `policy-type: IDENTITY_POLICY` to keep the previous behavior ([#183])

### Added

- `--log-level debug` emits one `policy_size=… measured=compact|as-written limit_key=… limit=… limit_source=check-config|policy-type file=<basename>` line per policy, so "which limit did it measure against, and where did that limit come from?" is answerable from a single run ([#183])
- `analyze` accepts `--config` / `-c`, like `validate`. The GitHub Action already passed `--config` to `analyze` whenever `config-file` was set, which failed argument parsing; `settings.hide_severities` was read from nowhere and `--run-all-checks` ran on built-in defaults. The config is loaded once, before any Access Analyzer call, so a malformed file fails without spending API calls, and the same config drives the Access Analyzer filter, `--run-all-checks` and its PR comment ([#183])
- `validate_policies(config=...)` accepts an already-loaded `ValidatorConfig`; `config_path` is ignored when it is given ([#183])
- `policy_size` reports `policy_size_type_ambiguous` (severity `warning`, not in the default `fail_on_severity`) when an Organizations policy type could not be told apart from the inferred one and its limit would be exceeded. An SCP has the identity-policy shape and an RCP the `Principal: "*"` resource-policy shape, so neither is auto-detected: an undeclared RCP-shaped policy of 5,121–6,144 bytes fits the managed limit applied to resource policies but not the RCP limit, and previously produced no finding. The candidate limit is measured as Organizations would measure it (as written, for a `.json` file). Inline limits are not guessed at — AWS applies them to the sum of an entity's inline policies, and they are declared with `policy_size.policy_type`. A declared type (`--policy-type`, a `policy_types:` glob, or `policy_size.policy_type`) never triggers the warning ([#183])
- `policy_size.organizations_measurement: compact` measures SCPs and RCPs minified, for pipelines that minify before submitting (Terraform's `jsonencode`). The default, `as_written`, no longer counts a UTF-8 byte-order mark, which is not part of the submitted document ([#183])

### Fixed

- `hide_severities` applies to Access Analyzer findings. `analyze` findings expose the same `error` / `warning` / `info` severities as the checks, but nothing filtered them, so a user who hid `info` to cut noise still got every SUGGESTION — in the console output, the PR comment, the job summary and the `--fail-on-warnings` exit code. Filtering happens before the report is rendered or counted, so a hidden severity is dropped completely, exactly as in the check pipeline: hiding `error` also clears the failure it caused. A policy that could not be validated at all keeps its error — a hard failure is not a finding and has no severity to hide ([#183])
- A check's options are read from the check's own level, and a `config:` sub-key is now reported instead of ignored. `policy_size.policy_type` pins which AWS size limit to enforce, but `defaults.py` and the docs showed it nested one level deeper under `config:` — where nothing reads it. Anyone who followed that guidance pinned no limit at all and got the policy-type default silently; `apply_config_to_registry` now warns once per run for each registered check that has one and names the ignored keys, and every reference to the nested form is corrected. `custom_checks:` module entries are unaffected — their options still belong under `config:` ([#183])
- A malformed `policy_types:` block is reported instead of discarded. Entries that are not `{pattern, type}` dicts — including the whole block written as a mapping (`"**/scp/*.json": SERVICE_CONTROL_POLICY`) — were dropped with no warning, so a user who believed they had declared their SCPs silently got identity-policy defaults and identity-policy size limits. Each rejected entry now logs what was wrong and which policy types are valid; valid entries alongside an invalid one are kept ([#183])
- Policy-level findings reach the inline PR review. `_find_issue_line` returned no line for a finding carrying `statement_index=-1` and no `line_number`, so `_post_review_comments` dropped it before the policy-level branch that exists to place exactly those findings could run — and it was not recorded as a context issue either. Every `policy_size` and `policy_structure` finding was invisible in the inline review (it remained in the summary comment and in the exit code); `privilege_escalation` was unaffected only because it hardcodes `line_number=1`. A policy-level finding that also names an action, resource or condition key is placed the same way instead of being dropped by the per-statement field search ([#183])
- A policy passed from the SDK (`validate_json`, `ValidatorContext.validate_json`) whose `policy_name` matches a file on disk is no longer checked against that file. The raw document behind structural checks and the `policy_size` measurement was re-read from any file at that path, so an unrelated `policy.json` in the working directory was validated in place of the dict; it is now used only when it parses to the policy being validated ([#183])
- A check loaded from a `custom_checks:` module entry runs with the entry's `severity`, `description` and `config:` options. `validate_policies` applies the config file a second time after custom checks load (so auto-discovered checks can be configured), and that pass replaced the entry's settings with the check's top-level block — usually absent — so the check silently ran with its class defaults. The top-level block is now layered on the entry: a key set in both takes the block's value, everything else set only in the entry is kept ([#184])
- `analyze` exits 1 when a policy could not be analyzed or a `--check-access-not-granted`, `--check-no-new-access` or `--check-no-public-access` check fails. The exit code counted only Access Analyzer findings, so a throttled or denied API call, or a policy granting an action the run was told to forbid, passed CI with exit 0 while the report showed the failure ([#185])

[#183]: https://github.com/boogy/iam-policy-validator/pull/183
[#184]: https://github.com/boogy/iam-policy-validator/pull/184
[#185]: https://github.com/boogy/iam-policy-validator/pull/185

## [1.27.2] - 2026-09-11

Fixes the "everything is fixed but the PR still looks dirty" case — PR labels whose names are not URL-safe could never be removed, and ignore records outlived the findings they silenced — and enforces the ignore store's anti-tampering guarantee, which had no callers and so had never been applied.

### Fixed

- `remove_label` percent-encodes the label name before putting it in the request path. httpx only escapes spaces, so a label containing `/`, `#`, `%` or `+` produced a wrong path and the delete silently 404'd — labels could be added (a JSON body) but never removed
- `get_labels` reads through pagination instead of a single page. GitHub caps the endpoint at 30 labels per page, so on a PR carrying more than that the validator's own labels could fall outside the "current" set and never be removed
- Ignore records are reconciled against each run's findings: once a finding is no longer reported, its record is dropped from the storage comment, so the PR summary stops showing an **Ignored Findings** count and table for issues that were already fixed. Reconciliation is scoped to the files a run validated, so a partial run cannot discard ignores for policies it never looked at
- Ignore records are verified against the reply comment that requested them, which nothing did before: `verify_ignored_findings` and `remove_invalid_findings` existed but had no callers, so the anti-tampering guarantee in their docstrings was never enforced and a hand-edited storage comment could silence findings under another user's name. A record is now dropped when its reply comment is gone (the ignore was revoked) or is authored by someone other than the recorded `ignored_by`. Verification reads one paginated review-comment listing instead of one API call per record, and an incomplete listing skips verification rather than revoking valid ignores — `_make_paginated_request(raise_on_error=True)` distinguishes a failed fetch from an empty one

## [1.27.1] - 2026-09-10

A remediation release. Trust-policy validation, PR inline-comment line resolution and condition-operator polarity are corrected across the board, and the MCP check catalog now reports what validation will actually do rather than class defaults.

### Changed

- A superseding check's suppression notice now lists only the check ids that check itself suppressed, and a superseder with nothing to suppress is no longer annotated
- `--log-level debug` emits one `skipped_checks=` line per policy naming the enabled checks that do not apply to the resolved policy type, so a boundary policy's excluded grant-shaped checks are visible
- `checks/utils/condition_matching.py` re-exports `base_operator`, `is_negated_operator` and `NEGATED_OPERATORS` from `core/condition_validators.py` instead of carrying a second copy; the core helper now uses the explicit negated-operator set rather than substring-matching `not`
- The trust-policy `validation_rules` opt-out — redefining an action with only the requirements you want enforced — is documented, along with the per-action condition requirements and the operator-polarity rules
- The MCP `iam://checks` and `iam://checks/{check_id}` resources resolve each check's `enabled` flag and `severity` through the session config on every read instead of asserting that every registered check runs at its class default; `iam://checks` entries carry `severity` and `enabled` alongside the unchanged `default_severity`

### Fixed

- A trust-policy action glob (`sts:AssumeRole*`) is validated against every rule it covers, not just the first one; an action naming a rule exactly is still validated against that rule alone
- Confused-deputy detection no longer accepts a negated operator on an `Allow`, or a `Null` condition asserting the key is absent, as source restriction — the same operator-polarity rule the required-condition check already applied
- A missing OIDC condition is reported against the statement's own provider (`token.actions.githubusercontent.com:sub`) instead of the raw `*:sub` pattern, and the example names the group that is actually missing
- Inline PR comments resolve field lines in YAML policies again: statement line mapping is shared with `PolicyLoader` (which now also handles a `Statement` key opening on the same line as its first statement) and the field scan is bounded by the next statement instead of counting braces, which never worked for YAML
- Statement line mapping is computed once per file per PR comment run instead of once per finding
- `fail_on_severity` falls back to `constants.HIGH_SEVERITY_LEVELS` everywhere; `pr_commenter` previously defaulted to `["error", "critical"]`, dropping `high` findings from the failure decision
- `suppress_superseded_findings` defaults to `true` at the config layer, matching the settings schema, defaults and docs
- The redundant-`IfExists` and `Deny`-suggestion messages keep a `ForAllValues:`/`ForAnyValue:` prefix exactly once and drop the `IfExists` suffix even when the operator is unknown, instead of printing `ForAllValues:ForAllValues:StringBogusIfExists`
- A `Sid` containing non-ASCII letters is reported with the characters AWS actually rejects, listed once each in the order they appear, instead of an empty or run-to-run-varying list
- Condition-key lookup only compiles patterns that contain `${`, so the placeholder cache is no longer filled with plain keys
- The MCP server builds its check registry on first use rather than at import, so importing `iam_validator.mcp.server` no longer loads and instantiates third-party entry-point plugins as a side effect

## [1.27.0] - 2026-09-10

Detections are now policy-type aware: in an SCP or RCP an `Allow` sets a boundary rather than granting access, so grant-shaped checks no longer fire there. Action matching is case-insensitive and honours `?`, and third-party checks can register themselves without a core edit. Custom checks built on an abstract base class load again, since required-attribute enforcement moved from class definition to registration.

### Added

- `applies_to_policy_types` on `PolicyCheck` — the policy types a check is meaningful for; `None` (the default) means all
- Third-party checks advertised under the `iam_validator.checks` entry-point group are discovered and registered automatically
- `validate_policies(max_concurrency=...)` to bound how many policies validate at once from the SDK
- `completion <shell> --install` writes the completion script to `~/.local/share/zsh/site-functions/_iam-validator` or `~/.local/share/bash-completion/completions/iam-validator` (honouring `XDG_DATA_HOME`) and prints the one-time shell-rc line; it always overwrites so the installed script cannot go stale
- `fetch_multiple_services(strict=False)` opts into logging a per-service fetch failure and omitting it from the result; the default (`strict=True`) still re-raises, matching the 1.26.0 contract
- Example fixtures for AWS's default organization policies and a Cognito identity-pool trust policy: `examples/iam-test-policies/service-control-policies/full-aws-access.json`, `examples/iam-test-policies/resource-control-policies/rcp-valid-full-aws-access.json` and `examples/trust-policies/cognito-identity-pool-trust-policy.json`. The two organization fixtures validate clean only with an explicit `--policy-type`, or a `policy_types:` glob, since neither shape is auto-detectable

### Changed

- Rename the `max_concurrency` setting from `max_concurrent`, and it now actually bounds how many policies validate at once (default 10). A config that still sets `max_concurrent:` under `settings:` is accepted but ignored without a warning, since the settings schema allows unknown keys — rename it to keep the bound you configured
- Statements within a policy are validated concurrently instead of one at a time; finding order is unchanged
- Remove the unused `fail_fast` setting; config files that still set it are unaffected
- The shipped `examples/configs/offline-validation.yaml` and `strict-security.yaml` drop `fail_fast` and use `max_concurrency`
- Service control policies no longer report wildcard-action or missing-condition findings on their `Allow` statements
- Resource control policies no longer report full-wildcard, wildcard-action, wildcard-resource, service-wildcard or missing-condition findings, matching the SCP behaviour
- WebIdentity (OIDC) trust policies must now carry `*:aud` plus one of `*:sub` or `*:amr`
- Service prefetch is bounded by the shared request semaphore instead of fixed batches of five
- Entry-point plugin discovery now lives in `check_registry.load_entry_point_checks`, breaking the `check_registry` ↔ `config_loader` import cycle
- Condition-operator semantics — the negated-operator set, `IfExists` handling and the `Deny` test — are consolidated in the new `checks/utils/condition_matching.py`, so `action_condition_enforcement`, `principal_validation`, `mfa_condition_check`, `trust_policy_validation` and `not_principal_validation` now agree on them instead of each carrying its own copy
- Glob-aware IAM matching moved to the new `core/aws_matching.py` (`core` must never import from `checks`); `checks/utils/aws_matching.py` re-exports `action_matches`, `compile_iam_glob` and `iam_glob_match`, so the historical import path still works
- Sensitive-action matching indexes the candidate list into a literal set plus its glob remainder, so the 490-entry default list no longer costs a full scan per action
- **Breaking-ish (intended):** `check_id`/`description` enforcement moved from `PolicyCheck.__init_subclass__` to `CheckRegistry.register()` — an intermediate base class that doesn't declare them can be defined again (previously, defining one raised at class-definition time and silently lost every check in the module that imported it), and enforcement now checks the instance, so a `check_id` implemented as a `@property` returning an empty string is caught instead of skipped

### Fixed

- Console panels no longer render with a ragged right border. `⚠️` and `ℹ️` are a base codepoint plus U+FE0F, which Rich measures as two cells while terminals advance one, so every line carrying one fell a column short of the panel width; console output now uses `constants.CONSOLE_ICON_WARNING` / `CONSOLE_ICON_INFO`, whose width Rich and the terminal agree on. Markdown, HTML and PR-comment output keep the original emoji
- The final status panel says "2 policies", not "2 policys"
- A `check_execution_error` finding now names the statement's `Sid`, logs the traceback, and can no longer be suppressed by another check's `supersedes`
- A check's `supersedes` declaration now suppresses only the checks it names, not every other check that reported on the statement
- Policy-level findings are no longer dropped for checks `full_wildcard` does not supersede, nor for boundary policies where `full_wildcard` never runs
- IAM action matching, including the sensitive-actions list, is now case-insensitive and treats `?` as a single-character wildcard, matching AWS
- Unknown IAM condition operators are now reported instead of silently ignored
- Negated condition operators, and a bare `Null` assertion, no longer satisfy a required `Allow` or trust-policy condition
- ARN account segments must now be exactly 12 digits, a wildcard, empty, or the literal owner `aws` used by AWS-managed policies (e.g. `arn:aws:iam::aws:policy/ReadOnlyAccess`), which was previously reported as `invalid_resource`
- A condition value of `*` for an ARN-typed key is no longer flagged as an invalid ARN format
- Policies with a single `Statement` object, and files or `--stdin` input carrying a UTF-8 BOM, are now accepted
- A check missing `check_id` or `description` now fails when it is registered instead of misbehaving silently
- Trust-policy rule and condition-key lookups are now case-insensitive
- Web-identity trust policies naming a bare provider domain (`cognito-identity.amazonaws.com`, `accounts.google.com`, `graph.facebook.com`, `www.amazon.com`) are no longer reported as an invalid provider format
- `<provider>:amr` is now recognized as a multivalued context key when `<provider>` looks like a domain (e.g. `cognito-identity.amazonaws.com:amr`), so a set operator on it is no longer flagged; a bare service-style key like `myservice:amr` is unaffected
- The OIDC claims `aud`, `sub`, `oaud` and `amr` are accepted on `sts:AssumeRoleWithWebIdentity` for any provider URL, so GitHub Actions trust policies no longer report `token.actions.githubusercontent.com:aud` and `:sub` as invalid condition keys. This is deliberately more permissive than AWS, which documents a different claim set per provider — `graph.facebook.com` exposes only `app_id`/`id`, and `www.amazon.com` only `app_id`/`sub`/`user_id` — so a claim valid for one provider is not rejected on another
- Condition keys whose provider identifier AWS templates as `${Name}` — GitHub Enterprise, self-hosted Buildkite, CircleCI orgs — now match the concrete key a policy uses
- Sid-format violations are reported once instead of twice and honour the `sid_uniqueness` severity setting
- An empty `Sid` is treated like an omitted one and no longer reported, since a statement needs no `Sid`
- MFA anti-pattern checks no longer flag AWS's own documented `Deny`-based MFA enforcement pattern
- `NotAction`/`NotResource`/`NotPrincipal` checks compare `Effect` case-insensitively
- The `NotPrincipal` finding message now names the statement's actual `Effect` instead of always claiming `Allow`
- AWS's managed `RCPFullAWSAccess` policy is no longer reported as an invalid RCP, when validated with an explicit `--policy-type RESOURCE_CONTROL_POLICY` or a `policy_types:` glob mapping — RCP has no shape auto-detection can recognize, so without one the same statement is read as a resource/identity policy and its full-wildcard grant is still flagged
- A bare `Action: "*"` is no longer treated as evidence of a trust policy, so AWS's default RCP shape no longer auto-detects as `TRUST_POLICY`
- A check declaring an `applies_to_policy_types` member that isn't a valid policy type now raises `ValueError` at registration instead of silently never running
- Condition operators with a lowercase or mixed-case `IfExists` suffix (e.g. `boolifexists`, `numericlessthanifexists`) are no longer silently skipped for type and value validation, matching the already-case-insensitive base-operator lookup; the `ForAnyValue:`/`ForAllValues:` set-operator prefix is likewise matched case-insensitively, and the redundant-`IfExists` suggestion now names the canonical base operator (e.g. `StringEquals`) instead of echoing back the same miscased operator it flagged
- In trust policies, a colon-less action glob such as `sts*` or `s*` was accidentally treated as matching every assume-role rule, because the glob was matched against the literal `sts:*` rather than the other way around; only the literal `sts:*` now does that. Such actions have no `service:` prefix and are still reported as `invalid_action`, so no valid policy loses coverage
- `completion <shell> --install` now prints exactly one accurate outcome — `installed to`, `updated`, or `is already up to date` — instead of always claiming to be installing before knowing whether the file changed
- `allow_template_variables` is now declared on the settings schema; it was already read by `resource_validation` and `action_resource_matching` but undeclared
- A `max_concurrency` below 1 is clamped to 1 with a warning instead of hanging or raising
- The settings schema now declares every setting the validator reads, matches the shipping defaults, and drops the phantom `parallel` and `max_workers` entries
- The MCP server's "Minimal Validation" org-config template no longer suggests the phantom `parallel` setting, and the `fail_on_severity` presets in the configuration guide no longer label `[error, critical]` as the default, which contradicted the documented `[error, critical, high]` in the same page
- An entry-point plugin that is not a `PolicyCheck`, or that duplicates a registered `check_id`, is logged and skipped instead of shadowing an existing check or aborting discovery
- A custom check that fails to load is logged instead of printed, so it no longer corrupts `--format json` output
- Service-reference cache reads and writes no longer block validation while waiting on disk
- Streaming validation honours `--aws-services-dir`, and resolves the policy type per file instead of forcing `IDENTITY_POLICY`
- Inline PR comments attach to the correct line instead of drifting to the next statement, including when `Statement` is a single object
- The documented `download-services` command and `completion fish` shell are corrected to the `sync-services` command and the `bash`/`zsh` shells the CLI actually provides, including the `--aws-services-dir` entry in the CLI's own `--help` output
- `NullIfExists` and its casing variants are reported as an invalid operator — AWS does not accept `IfExists` on `Null`
- `policy_structure` no longer rewrites the caller's policy dict in place when `Statement` is a single object
- A policy file is read once per PR comment run instead of once per finding
- `examples/configs/full-reference-config.yaml` now passes the validator's own config schema — `settings.hide_severities` was set to `None`, which YAML reads as the string `"None"` rather than a list
- The reference config documents every option the validator reads, including `settings.suppress_superseded_findings`, `on_check_error`, `comment_tag`, `ignore_settings`, `documentation`, the top-level `policy_types:` glob mapping and `custom_checks:` list, the `ifexists_condition_usage` and `service_wildcard` options, `sensitive_action_patterns`, and the `merge_strategy` / requirement keys of `action_condition_enforcement`
- The reference config no longer misreports `trust_policy_validation` as opt-in, nor omits the `inline_role_trust`, `scp` and `rcp` keys of `policy_size.size_limits`
- `policy_type_validation` and `rcp_best_practices` no longer log "Unknown check ID" when configured — both were missing from `KNOWN_CHECK_IDS`

## [1.26.0] - 2026-09-03

Two unsound failure modes: a check that raised, and an action that could not be parsed, both ended with the validator reporting the policy clean. A run that cannot finish validating a policy must not pass it.

### Added

- `settings.on_check_error` (default `fail`) controls what happens when a check raises instead of returning findings. `fail` reports a `check_execution_error` finding at severity `error`; `warn` restores the previous log-only behaviour, for anyone who loads third-party custom checks and would rather not gate a run on their stability

### Fixed

- Report a check that raises instead of passing the policy clean. A raising check returns no findings, so the statement it was given went unvalidated by it — the registry logged `Check '<id>' failed` at warning level, dropped the check's entry, and a run gated on `error` reported the policy clean with nothing in the output saying validation had been incomplete. The exception now becomes a `check_execution_error` finding at severity `error` naming the check and the exception, on all five execution paths. That also removes an inconsistency: the single-enabled-check branch of `execute_checks_parallel` had no exception handling and propagated, so behaviour on a failing check depended on how many checks were enabled and whether parallel execution was on. The finding bypasses `_process_issues` deliberately — it is about the check, not from it, so the failing check's own `ignore_patterns` and severity overrides cannot silence the notice that it crashed. A buggy custom check now fails the run instead of degrading quietly; set `on_check_error: warn` to opt out
- Report unparseable actions instead of aborting the check. `AWSServiceFetcher.validate_action`, `validate_actions_batch` and `validate_condition_key` called `parse_action` outside a `try`, so an action whose service prefix cannot be parsed raised `ValueError` out of the check — `action_validation` and `condition_key_validation` were silently skipped for that statement and the policy passed, including for the valid actions sitting next to the malformed one. The most common real-world case is a wildcard service prefix such as `"*:Untag*"`, written to cover an action across services, which AWS rejects outright with `MalformedPolicyDocument: Action vendors (e.g., aws, ec2, etc.) must not contain wildcards`. All three entry points now return their documented result type, and `describe_action_format_error` explains the failure: it names the wildcard-vendor case, quotes the AWS error, and suggests one action per service while noting that a wildcard inside the action _name_ is fine. A missing `":"` separator gets its own message, and both `*` and `?` count as a wildcard in the service prefix, matching AWS, which rejects `"ec?:DescribeTags"` identically

## [1.25.1] - 2026-08-31

### Changed

- Upgrade locked dependencies: `boto3`/`botocore` 1.43.66 → 1.43.83, `pydantic` 2.13.4 → 2.13.5, `fastmcp` 3.4.6 → 3.4.7, `ruff` 0.16.1 → 0.16.5, `mypy` 2.3.0 → 2.3.1, `starlette` 1.4.1 → 1.6.0, `cryptography` 50.0.0 → 50.0.1 and their transitive dependencies. Declared version floors are unchanged, so the supported range is not narrowed
- Lower `set_operator_validation` from `error` to `warning`. This repository defines `error` as "AWS will reject the policy", but AWS accepts a set operator on a single-valued key — its documentation only states "Do not use condition set operators `ForAllValues` or `ForAnyValue` with single-valued context keys" as guidance. This also softens the 1.25.0 change that newly flagged `s3:x-amz-grant-*` and `ec2:ResourceTag/*`: those findings no longer fail a run gated on `error`. Set `severity: error` under `set_operator_validation` to restore the previous behaviour
- Lower `action_resource_matching` from `error` to `medium` in the default config, matching the severity the check class, the docs and `iam_validator/checks/CLAUDE.md` have always declared — AWS accepts a policy whose resource ARN does not match the action's resource type, it simply fails to grant
- Raise the `sid_uniqueness` check class default from `warning` to `error`, matching the default config, the docs and AWS: "In IAM, the Sid value must be unique within a JSON policy". Only callers that ran the check without a `ValidatorConfig` (the SDK, direct instantiation) saw `warning`; every CLI run already reported `error`
- Type-annotate the codebase so `uv run mypy iam_validator/` is clean (66 errors in 26 files → 0). Empty-collection accumulators carry explicit element types, `_query_arn_table` declares the `list[str]` branch it could already return, and eight locals that reused an outer name for a different type were renamed. No runtime behaviour changes

### Fixed

- Match condition key names case-insensitively in `find_matching_condition_key` and `AWSGlobalConditions`, so `"s3:requestobjecttagkeys"` and `"aws:sourceip"` resolve to the same AWS metadata as their canonically cased spellings — AWS states condition key names are not case-sensitive, and the case-sensitive lookups produced a false `set_operator_on_single_valued_key` on miscased multivalued keys and a false unknown-key finding on miscased global keys. Tag keys after the `/` are matched case-insensitively too (AWS: "Tag keys are not case-sensitive")
- Drop the `StringEquals` operator pin from the `aws:PrincipalOrgPaths` entry in `CROSS_ACCOUNT_ORG_REQUIREMENT`, so a cross-account root policy guarded with `ForAnyValue:StringLike` is no longer reported as missing the required org condition — `aws:PrincipalOrgPaths` is multivalued and requires a set operator, and `StringEquals` does not expand the trailing `/*` the suggested example relied on
- Add six global condition keys AWS documents but `AWS_GLOBAL_CONDITION_KEYS` was missing, which `condition_key_validation` reported as unknown: `aws:CalledViaAWSMCP`, `aws:IsMcpServiceAction`, `aws:ViaAWSMCPService`, `aws:ViaCustomerDomain`, `aws:SignInSessionArn` and `aws:SourceVpcArn`. AWS's own documented example policies for all six now validate clean
- Reject a bare `Null` condition as proof that a `principal_condition_requirements` or `action_condition_requirements` entry is satisfied — `Null` only asserts a key's presence or absence and never constrains its value, so `"Null": {"aws:PrincipalOrgID": "false"}` alone cleared the cross-account org requirement it could not enforce
- Match condition keys and operators case-insensitively in the `principal_validation` and `action_condition_enforcement` requirement lookups, so `"stringequals"` / `"aws:principalorgid"` no longer produce a false `missing_principal_condition_*` or missing-condition finding
- Pair a `Null` check with its set-operator key case-insensitively in `set_operator_validation`, so `"Null": {"aws:tagkeys": "false"}` suppresses `forallvalues_allow_without_null_check` on `aws:TagKeys` as the canonically cased spelling already did, and stop treating a miscased `"AWS:"` prefix as a service prefix when resolving the key's type
- Correct the severities documented for `sid_uniqueness` (`warning` → `error`) and `action_condition_enforcement` (`error` → `high`) in the check reference, and stop `examples/mcp-llm-instructions/organization_config.yaml` from lowering `sid_uniqueness` to `warning` while raising every neighbouring check
- Correct the `sid_uniqueness` module docstring and default-config comment: unique Sids are an AWS requirement, not a best practice, and the Sid charset AWS accepts is `A-Z a-z 0-9` only — not hyphens and underscores, which the check's own regex has always rejected
- Type all seven multivalued global condition keys as `ArrayOfString` in `AWS_GLOBAL_CONDITION_KEYS` — `aws:ResourceOrgPaths` alone carried it, leaving the table contradicting `is_multivalued_context_key` for the other six

## [1.25.0] - 2026-08-30

### Changed

- **Breaking-ish (intended):** treat `s3:x-amz-grant-*` and `ec2:ResourceTag/*` as single-valued, so a set operator on them now raises `set_operator_on_single_valued_key` — the Service Authorization Reference types both as `String`, not `ArrayOfString`, and `ec2:ResourceTag/*` was the only `ResourceTag` variant exempt from the error that `aws:ResourceTag/*` and every other service prefix already produced. Genuinely multivalued service keys keep working: they are resolved from their `ArrayOf` prefix in the Service Authorization Reference. A policy that used a set operator on these keys passed on 1.24.0 and now fails at severity `error` ([#164])

### Fixed

- Treat `aws:CalledVia` as multivalued, so a set operator on it no longer raises `set_operator_on_single_valued_key` — AWS types it `Value type - Multivalued`, and multivalued keys require one; `aws:CalledViaFirst` and `aws:CalledViaLast` stay single-valued
- Treat `aws:PrincipalServiceNamesList`, `aws:SourceOrgPaths` and `aws:VpceOrgPaths` as multivalued, completing the set of 7 keys AWS documents as `Value type - Multivalued` — AWS states outright that each requires `ForAnyValue` or `ForAllValues`, and `principal_validation` already recommends `ForAnyValue:StringLike` on `aws:SourceOrgPaths` for OU-level confused deputy protection ([#162])

## [1.24.0] - 2026-08-21

### Added

- Add `not_resource_deny_review` (low) and `not_resource_deny_ineffective` findings to `not_action_not_resource` for `NotResource` used with `Deny` — mirrors the existing `NotAction` + `Deny` checks on the resource axis; a `NotResource: "*"` exclusion denies nothing ([#155])
- Add `ineffective_deny_carve_out` finding to `principal_validation` for a `Deny` with a negated principal condition (e.g. `ArnNotEquals` on `aws:PrincipalArn`) that carves out every principal, closing the gap left when migrating off `NotPrincipal` ([#153])

### Fixed

- Skip `Deny` statements in `principal_validation` (blocked principals, the `{"Service": "*"}` wildcard, `allowed_principals`, `principal_condition_requirements`) — a `Deny` over `Principal` grants nothing, so these rules produced false positives; `NotPrincipal` denies remain fully checked ([#153])

## [1.23.2] - 2026-08-07

### Fixed

- GitHub Action: space-separated `path` inputs are recognized again. Since 1.22.0 the path-parsing loops split `$INPUT_PATH` with `IFS=$'\n'` only, so a space-separated file list (what `tj-actions/changed-files` emits by default) collapsed into one non-existent path and the action reported `No IAM policies found. Skipping validation.` Both loops now split on newlines and whitespace, with globbing disabled (`set -f`) so path values are still never expanded by the shell. Before 1.22.0 the same loops used an unquoted `${{ inputs.path }}` template splice, whose literal word boundaries hid the issue; removing that splice (a deliberate injection fix) exposed it.

### Changed

- Refresh `uv.lock` dependency versions: `cryptography` 50.0.0, `starlette` 1.4.1, `boto3`/`botocore`/`types-boto3` 1.43.66, `fastmcp`/`fastmcp-slim` 3.4.6, `pydantic-settings` 2.15.0, `sse-starlette` 3.4.8, `librt` 0.15.0, `ast-serialize` 0.7.0, `cffi` 2.1.1, `ruff` 0.16.1, `coverage` 7.15.4, `cyclopts` 4.22.5, and other transitive pins.

## [1.23.1] - 2026-07-30

### Changed

- Refresh `uv.lock` dependency versions: `boto3`/`botocore`/`types-boto3` 1.43.59, `s3transfer` 0.19.2, `fastmcp`/`fastmcp-slim` 3.4.5, `mcp` 1.29.0, `h2` 4.4.0, `sse-starlette` 3.4.6, `uvicorn` 0.52.0, `joserfc` 1.7.4, `cyclopts` 4.22.3, `certifi` 2026.7.22, and other transitive pins.

## [1.23.0] - 2026-07-20

RCP/SCP modernization: catches up with AWS Organizations changes through mid-2026 (RCP service expansion, SCP full IAM language) and removes four verified false positives.

### Added

- New `rcp_best_practices` check (enabled by default, runs only for `RESOURCE_CONTROL_POLICY`), grounded in AWS's official example RCPs: `rcp_blanket_deny` (low) flags Deny statements with no `Condition` — legal, but they block ALL principals including your own org's admins; `rcp_missing_service_carveout` (medium) flags org-boundary denies (`StringNotEquals*` on `aws:PrincipalOrgID` / `aws:PrincipalOrgPaths` / `aws:PrincipalAccount`) that lack the canonical `BoolIfExists aws:PrincipalIsAWSService: false` carve-out, which can break AWS service-to-service calls.
- RCP shape hint: an un-declared policy whose statements are all `Deny` + `Principal: "*"` + service-prefixed actions + `Resource: "*"` now gets an info-level `policy_type_hint` recommending `--policy-type RESOURCE_CONTROL_POLICY` (RCPs cannot be auto-detected).
- `additional_rcp_services` config option on `policy_type_validation`: accept service prefixes AWS adds to RCP support without waiting for a validator release.

### Changed

- `RCP_SUPPORTED_SERVICES` expanded from 11 to 26 service prefixes per current AWS Organizations documentation (verified 2026-07-20): adds `appconfig`, `appstream`, `autoscaling`, `codebuild`, `codecommit`, `comprehend`, `comprehendmedical`, `dax`, `health`, `kinesisvideo`, `signin`, `support`, `textract`, `transcribe`, `translate`. Valid RCPs for these services no longer get false `unsupported_rcp_service` errors.
- `policy_type_validation` is now a registered `PolicyCheck` (was a standalone always-on function): it appears in the check inventory and supports the standard config system (enable/disable, severity, `ignore_patterns`). Its dormant duplicate SCP size check (`scp_size_exceeded`) was removed — the SCP 5,120-byte limit is enforced by `policy_size` (`policy_size_exceeded`), byte-accurately, since 1.19.0.
- Confused-deputy check (`confused_deputy_risk`) accepts `aws:SourceOrgID` / `aws:SourceOrgPaths` as valid protection alongside `aws:SourceArn` / `aws:SourceAccount`, and suggests them as the org-wide remediation.
- Wildcard-principal condition requirements (`missing_principal_condition_any_of`) accept `aws:SourceOrgID`, `aws:SourceOrgPaths`, `aws:PrincipalOrgID`, and `aws:PrincipalOrgPaths` as valid restrictions for `Principal: "*"`.
- Guardrail-policy noise reduction: `principal_validation` is skipped for `RESOURCE_CONTROL_POLICY` (RCPs are required by AWS syntax to use `Principal: "*"`; RCP guidance moved to `rcp_best_practices`), and the wildcard trio (`wildcard_resource`, `service_wildcard`, `full_wildcard`) is skipped for `SERVICE_CONTROL_POLICY` (allow-list SCPs legitimately use `Resource: "*"` and service wildcards).

### Removed

- **Reverts part of 1.22.0:** the `invalid_scp_allow_resource` and `invalid_scp_allow_condition` errors. AWS Organizations supports the full IAM policy language in SCPs since 2025-09-19 (conditions, scoped resource ARNs, `NotAction`/`NotResource`, leading/middle `Action` wildcards — no opt-in, all commercial and GovCloud regions), so SCP Allow statements with conditions or scoped resources are valid and no longer flagged.

## [1.22.0] - 2026-07-19

A security-hardening release closing gaps in the project's own GitHub Action / CI / parsing surface and expanding IAM validation coverage. New checks ship enabled by default.

### Added

- Six new cross-statement `iam:PassRole` privilege-escalation combos in the default `sensitive_action` config (`all_of` patterns, severity `high`, enabled by default): `glue:CreateDevEndpoint`, `cloudformation:CreateStack`, `sagemaker:CreateNotebookInstance`, `ssm:SendCommand`, `codebuild:CreateProject`, and `datapipeline:CreatePipeline`+`datapipeline:PutPipelineDefinition` — each paired with `iam:PassRole`. Previously only `ec2:RunInstances`+`iam:PassRole` was covered. Each finding ships an `iam:PassedToService`-based remediation example. (Standalone unconditioned `iam:PassRole` remains flagged critical by `action_condition_enforcement`; the combos add the concrete escalation vector.)
- SCP Allow-statement validity errors in `policy_type_validation` (enabled by default): an `Effect: Allow` statement in a `SERVICE_CONTROL_POLICY` now errors when its `Resource` is not exactly `"*"` (`invalid_scp_allow_resource`) or when it carries a `Condition` (`invalid_scp_allow_condition`). Per AWS Organizations SCP syntax, Allow statements support only `Resource: "*"` and no `Condition` — AWS rejects anything else, so these are validity errors. Deny statements may still scope resources and use conditions.
- JSON nesting-depth guard (`constants.MAX_JSON_NESTING_DEPTH`, 100 levels): pathologically nested policy JSON now produces a clean parsing error instead of an uncaught `RecursionError`. Applies to file loading and `PolicyLoader.parse_policy_string`, which also enforces the size limit now (SDK parity).
- `--allow-config-custom-checks` flag (CLI) / `validate_policies(..., allow_config_custom_checks=True)` (SDK): opt-in required to auto-discover custom checks from a `custom_checks_dir` set only in the YAML config file (see Security).

### Changed

- **Breaking-ish (intended):** a policy file that fails to load for _any_ reason — including unexpected internal errors like `RecursionError` — is now recorded in `parsing_errors` and fails the run. Previously the generic error path returned `None` without recording anything, so a broken file was silently skipped and the run stayed green (a validation bypass in CI). A pipeline that formerly passed by silently skipping a broken file will now correctly fail.
- `PolicyLoader` default `max_file_size_mb` lowered from 100 MB to 10 MB (`constants.DEFAULT_MAX_POLICY_FILE_SIZE_MB`) as a memory-DoS guard — still ~1000× a real IAM policy, and configurable via `PolicyLoader(max_file_size_mb=...)`. An over-size file fails the run only when explicitly targeted (single-file `--path`); recursive directory scans still skip it with a logged warning, so large unrelated JSON/YAML in a scanned tree cannot false-fail a run.
- **Security:** custom-check auto-discovery from a `custom_checks_dir` set **only** in the YAML config file now requires `--allow-config-custom-checks` (or the SDK argument). Auto-discovery executes every `.py` file in the directory, and the config file often ships in the same repository as the untrusted policies being validated — mere config presence is no longer treated as consent. An explicit `--custom-checks-dir` (CLI/Action input/SDK argument) is always honoured; a skipped config-referenced directory logs a clear warning.
- **Security:** the AWS Service Reference HTTP client no longer follows redirects (`follow_redirects=False`) — the API is a fixed host that never redirects, and following them would let a spoofed response steer requests to an arbitrary host.
- **Security:** the HTML formatter loads Chart.js version-pinned (`chart.js@4.5.0`) with a Subresource Integrity hash and `crossorigin="anonymous"`, so a compromised CDN cannot inject arbitrary script into generated reports (previously an unpinned `cdn.jsdelivr.net/npm/chart.js` with no SRI).
- Confused-deputy findings (`confused_deputy_risk`) use policy-shape-neutral wording. The check fires at the statement level on both role trust policies and resource policies (SNS/SQS/S3/…), but the message was hard-coded "Trust policy allows service principal …" — it now reads "Statement allows service principal …" and the suggestion covers both shapes. Wording change only; detection is unchanged.
- Bumped pinned GitHub Actions (`github/codeql-action` 4.37.0, `astral-sh/setup-uv` 8.3.2, `softprops/action-gh-release` 3.0.2) and refreshed `uv.lock` dependency versions.

### Fixed

- **Security (GitHub Action):** all `${{ inputs.* }}` values consumed by `run:` steps in `action.yaml` are now passed through `env:` variables instead of being template-spliced into the shell script. Previously, a workflow that wired untrusted event data into an action input (e.g. `path: ${{ github.event.pull_request.title }}`) allowed shell command injection via `$(…)`, backticks, or `;`. Behavior is unchanged for legitimate inputs (newline-separated multi-path values still word-split). The `comment-tag` input is validated against the `COMMENT_TAG_PATTERN` character set (1-32 chars, `[A-Za-z0-9._-]`) before it reaches the command line.
- **Security (GitHub Action):** `public-access-resource-type` no longer wraps the value in literal single quotes, which previously failed the CLI's `choices` validation when `check-no-public-access` was enabled.
- **Security (CI):** `pre-release.yml` routes the PR title and branch name through `env:` before interpolating them into release-notes and step-summary heredocs, preventing command substitution from a crafted PR title or branch name.
- **Security (PR comments):** attacker-controlled policy fields (`Sid`, `Action`, `Resource`, condition keys, and messages/suggestions/examples that embed them) are sanitized at the render boundary (`ValidationIssue.to_pr_comment`) via `constants.sanitize_untrusted_comment_text()`. Crafted values can no longer forge the bot's HTML markers (`<!-- iam-policy-validator-* -->`, `<!-- finding-id: … -->`) or break out of code spans / `<details>` sections. Normal findings render byte-identical; finding fingerprints are still computed from raw values, so finding IDs and dedup keys are unchanged.
- **Security (PR comments):** bot-comment lookups (`_find_all_comments_with_identifier`, `get_bot_review_comments_with_location`, `cleanup_bot_review_comments`, `_get_bot_comments_by_fingerprint`, `scan_for_ignore_commands`, and the ignored-findings store) now require markers anchored at a line start within the first 10 lines of the body (`constants.body_has_anchored_marker()`) instead of a bare substring match. Comments that merely quote — or maliciously embed — a marker deeper in their body are no longer treated as bot comments, so they cannot poison comment dedup/update/delete or the ignore store.
- **Security:** AWS service names are sanitized to a path-safe basename (`iam_validator.core.aws_service.storage.service_filename()`) before being used as filenames on both the `sync-services` write path (names come from the remote `_services.json`) and the offline-mode read path. A malicious name like `../../etc/x` can no longer escape the target directory.
- Docs: `custom_checks_dir` is a top-level config key — the custom-checks guide previously showed it nested under `settings:`, where it was never read.

## [1.21.1] - 2026-06-18

### Changed

- Bump Python dependency versions in `uv.lock`.

## [1.21.0] - 2026-05-01

### Added

- `--comment-tag <TAG>` flag on `validate`, `analyze`, and `post-to-pr` commands, plus matching `comment-tag` GitHub Action input and `comment_tag:` config setting. When set, PR summary, review, analyzer, and ignored-findings HTML markers are suffixed with `:<TAG>` so multiple validator runs on the same PR (e.g. one per policy type) maintain independent comment threads instead of overwriting each other (#103).
- `iam_validator.core.constants.scoped_marker(base, tag)` helper and `COMMENT_TAG_PATTERN` regex (`[A-Za-z0-9._-]{1,32}`) — single source of truth for tag validation and marker scoping.
- `PRCommenter(..., comment_tag=...)`, `IgnoredFindingsStore(..., comment_tag=...)`, `IgnoreCommandProcessor(..., comment_tag=...)`, and `filter_ignored_findings(..., comment_tag=...)` constructor / function parameters.
- `ValidationIssue.to_pr_comment(..., review_identifier=...)` parameter so producer and consumer of inline review comments use the same scoped marker.

### Fixed

- PR comments overwriting each other when validator runs in parallel for different policy types (e.g. POLICY + ROLE). Pre-fix, every run shared the same hardcoded HTML markers (`SUMMARY_IDENTIFIER`, `REVIEW_IDENTIFIER`, `ANALYZER_IDENTIFIER`, `IGNORED_FINDINGS_IDENTIFIER`) and the second run's `update_or_create_*` flow PATCHed the first run's canonical comment. Setting distinct `--comment-tag` values per run scopes each run's markers so independent comment threads coexist on the PR (#103).

### Compatibility

- Backward compatible: when `--comment-tag` / `comment_tag:` is unset (the default), the legacy markers are produced byte-for-byte and `IgnoredFindingsStore` continues to load comments stored under the pre-1.21.0 un-scoped marker. Existing PR comments and stored ignores remain matchable without any user action.

## [1.20.0] - 2026-05-01

### Added

- `suppress_superseded_findings` setting (default `true`): when a bare `Allow Action:* Resource:*` statement is detected, a single `critical` finding from `full_wildcard` is surfaced and all redundant statement-level and policy-level findings for that statement are suppressed — including custom checks. Sibling statements are unaffected. Set to `false` to restore the previous behaviour.
- `Statement.is_full_wildcard_allow()` predicate and `PolicyCheck.supersedes` / `PolicyCheck.matches()` extension points (zero-cost defaults for existing checks).
- Centralized `IAM_POLICY_VERSION_CURRENT` / `IAM_POLICY_VERSION_LEGACY` / `IAM_POLICY_VERSIONS_VALID` in `iam_validator/core/constants.py` so MCP, fix tools, and templates source the IAM policy language version from one place.
- `iam_validator/mcp/check_metadata.py` — curated examples and fix steps for 12 built-in checks. MCP `get_issue_guidance` and `get_check_details` now return registry-driven defaults for any registered check (previously hardcoded for 5–6 checks).
- MCP `--custom-checks-dir` and `--aws-services-dir` flags (CLI parity). Paths are stored on `SessionConfigManager` and forwarded to `validate_policies()` by the validation tools.
- MCP `aws_access_analyzer_validate` tool — wraps AWS Access Analyzer ValidatePolicy in `asyncio.to_thread`. Lifespan caches `boto3.Session` instances per `(region, profile)` to amortise the ~50 ms session-construction cost across calls.
- `AccessAnalyzerValidator(session=...)` keyword argument so MCP can pass a shared boto3 session instead of reconstructing one per call.
- MCP `--profile {full,validate-only,validate-and-query,no-generation,read-only}` flag for token-efficient sessions (FastMCP tag-based gating). `--list-profiles` prints the taxonomy and exits.
- MCP `get_active_profile` tool — introspect the active profile and the tools it currently exposes.
- MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) on every registered tool so MCP clients can reason about side-effects without parsing names.
- Parameterised resources `iam://sensitive-actions/{category}` and `iam://checks/{check_id}` (replace the demoted tools — see Compatibility).
- FastMCP in-process `Client` transport tests (`tests/mcp/test_transport.py`) for protocol-level coverage of tool registration, annotations, profiles, and tool errors.

### Changed

- MCP `build_arn` validates the `partition` argument against `ARN_PARTITION_REGEX` and rejects unknown partitions instead of silently accepting them. Supported partitions: `aws`, `aws-cn`, `aws-us-gov`, `aws-eusc`, `aws-iso`, `aws-iso-b`, `aws-iso-e`, `aws-iso-f`.
- MCP `get_issue_guidance` / `get_check_details` now source description and default severity from the check registry. Curated examples / fix steps live in `iam_validator/mcp/check_metadata.py`. The `related_tools` field has been renamed to `related` (covers both tools and resource URIs).
- MCP `build_arn` now consults the live AWS service reference (cached) instead of a hardcoded 9-service map. Supports all partitions in `ARN_PARTITION_REGEX` (incl. `aws-eusc`, `aws-iso*`) and multi-placeholder ARN templates via a new `placeholders` dict argument. Returns `{arn, valid, notes, format_template, unfilled_placeholders}`. The `resource_name` argument is deprecated (removal target v1.21.0) — pass `placeholders={...}` instead.
- Single-call MCP query tools (`query_service_actions`, `query_action_details`, `expand_wildcard_action`, `query_condition_keys`, `query_arn_formats`) now reuse the lifespan-managed `AWSServiceFetcher` instead of constructing a new one per call. Fewer HTTP connections, warmer cache. `validate_policy` / `validate_policies_batch` continue to construct their fetcher inside `validate_policies()` — see follow-up issue for fetcher reuse there.
- `validate_policies_batch` accepts a `max_concurrency` parameter (default 10) and uses an `asyncio.Semaphore` to cap parallel validations.
- `get_shared_fetcher` log noise demoted from WARNING to DEBUG.
- FastMCP minimum bumped from `>=2.14.1` to `>=3.2,<4` — we now rely on v3 `enable(only=True)` semantics for tag-based gating.
- MCP `BASE_INSTRUCTIONS` slimmed from ~2.6 KB to ~700 chars: per-tool guardrails relocated to individual tool docstrings; the server-level instructions retain only Core Principles, Absolute Rules, the Validation Loop Prevention guardrail, and resource pointers.
- MCP `explain_policy` now sources access-level classification from the live AWS service reference (Read/Write/List/Tagging/Permissions management) instead of a name-prefix heuristic. Surfaces `NotAction`/`NotResource`/ `Principal:*`/`NotPrincipal` as explicit security concerns. Effect comparison is case-insensitive.
- MCP `compare_policies` now uses canonical statement signatures (effect + sorted actions/resources/principals + canonical-JSON conditions) instead of positional indexing. Reports added/removed `NotAction`, `NotResource`, `Principal`, `NotPrincipal`, and condition keys independently. No more phantom diffs from re-ordering Sid-less statements.
- MCP `aws_access_analyzer_validate` adds a `partition` argument and defaults `region` to the canonical region per partition (e.g. `aws-cn` → `cn-north-1`, `aws-us-gov` → `us-gov-west-1`). Adds `timeout_seconds` (default 30s) so a hung AWS endpoint cannot block the MCP server. Centralized in `core/constants.PARTITION_DEFAULT_REGION`.
- MCP `fix_policy_issues` action-case normalization now also handles `NotAction` (previously only `Action`). `unfixed_issues` always returns a list; `unfixed_count` is exposed separately for clients that want the count.
- MCP `quick_validate` `wildcards_detected` now correctly fires for `full_wildcard` issues (previously missed; only the three lower-severity wildcard checks were in the set).
- MCP DRY: extracted `issue_to_dict()` helper in `mcp/tools/validation.py`. `validate_policy`, `validate_policies_batch`, `generate_policy_from_template`, `build_minimal_policy`, and `fix_policy_issues` all use it — single source of truth for the verbose-vs-lean issue projection.

### Fixed (P0 — accuracy)

- MCP `validate_policy` (and every wrapper that calls it) now wraps malformed input in a clean `ToolError` instead of letting Pydantic's `ValidationError` stack trace leak through the MCP protocol.
- MCP `--instructions` and `--instructions-file` are now in an argparse mutually-exclusive group. Previously `--instructions` was silently ignored if both were supplied.

### Removed (demoted to resources)

- `list_templates`, `list_checks`, `list_sensitive_actions`, `get_check_details` are no longer registered as MCP tools. Fetch them via the resource URIs:
  - `iam://templates`
  - `iam://checks`
  - `iam://sensitive-actions/{category}`
  - `iam://checks/{check_id}`

### Token cost (per profile, instructions + tool descriptions, characters)

| Profile              | Tools | Instr | Tool descs | Total | % full |
| -------------------- | ----- | ----- | ---------- | ----- | ------ |
| `full`               | 33    | 1128  | 3900       | 5028  | 100%   |
| `validate-only`      | 5     | 1128  | 481        | 1609  | 32%    |
| `validate-and-query` | 13    | 1128  | 1045       | 2173  | 43%    |
| `no-generation`      | 28    | 1128  | 3306       | 4434  | 88%    |
| `read-only`          | 28    | 1128  | 3444       | 4572  | 90%    |

### Compatibility

- Default MCP profile is `full` — existing Claude Desktop / Cursor configs see no behavioural change unless they explicitly pass `--profile`.
- `--profile` requires a server restart to take effect — MCP clients cache tool catalogs per session.
- `build_arn(resource_name=...)` is **deprecated** and emits a warning. Prefer `placeholders={...}`. Removal target: v1.21.0.
- `list_templates`, `list_checks`, `list_sensitive_actions`, `get_check_details` are **demoted from tools to resources**. MCP clients that previously called these tools must switch to fetching the corresponding resource URI.
- FastMCP minimum bumped to `>=3.2,<4`. Users on `fastmcp<3` must upgrade via `uv sync --extra mcp`.

### Notes

- **Breaking (noise reduction):** existing PR comments anchored to the suppressed check IDs become orphans on the next run and are cleaned up automatically. Set `suppress_superseded_findings: false` to restore all findings.

---

## [1.19.1] - 2026-04-28

### Changed

- Reuse PR comments to minimize timeline noise — summary and inline review comments now update existing comments in place by id, post only the surplus, and delete only stale leftovers. Same part count across runs produces zero `POST`/`DELETE` calls
- Centralize HTML comment markers in `iam_validator/core/constants.py` (`ANALYZER_IDENTIFIER`, `ISSUE_TYPE_MARKER_FORMAT/PATTERN`, `FINDING_ID_MARKER_FORMAT`, `FINDING_ID_STRICT/LOOSE_PATTERN`) and route every producer/parser through them. Default identifier params on `update_or_create_comment` / `post_multipart_comments` now resolve to `SUMMARY_IDENTIFIER` instead of an orphan literal
- Centralize GitHub comment-size limits: add `GITHUB_COMMENT_HARD_LIMIT = 65536` and use the existing `GITHUB_MAX_COMMENT_LENGTH` / `GITHUB_COMMENT_SPLIT_LIMIT` from the call sites that previously inlined literals
- Extract `ARN_PARTITION_REGEX` and source it from `DEFAULT_ARN_VALIDATION_PATTERN` and the trust-policy SAML/OIDC provider patterns so all AWS partitions (`aws`, `aws-cn`, `aws-us-gov`, `aws-eusc`, `aws-iso*`) validate consistently

### Fixed

- Fix `action_resource_matching` rejecting `s3vectors` `VectorBucket` ARNs (and any future service whose resource-type name contains `bucket` and whose pattern uses `bucket/${Name}`). The no-slash rule now keys on the ARN pattern itself, not the resource-type name
- Fix the PR summary comment becoming stale on busy PRs (lookup wasn't paginated) and after multi-part → single-part transitions (orphans left behind). Both paths now share `_sync_comments_with_identifier`, which paginates lookup, updates oldest-first, and deletes only the surplus
- Fix trust-policy SAML/OIDC validation rejecting GovCloud, China, and ISO partitions — the provider patterns previously hardcoded `arn:aws:`
- Fix `get_pr_files()` conflating API failure with an empty PR — both returned `[]`, causing the inline-review-comment cleanup phase to silently skip aggressive deletion on a transient 5xx. It now returns `None` on failure and `[]` only for genuinely empty PRs
- Fix `_sync_comments_with_identifier` reporting `success=False` when an orphan delete returned 404 — the canonical comment was already updated, so the user-visible state is correct. 404 / transient orphan-delete errors now log a warning without failing the overall operation

---

## [1.19.0] - 2026-04-22

### Added

- Add Claude Code skill at `skills/iam-policy-validator/` with `.claude-plugin/` marketplace manifest — users can install a CLI-based Claude Code plugin via `/plugin marketplace add boogy/iam-policy-validator` and `/plugin install iam-policy-validator@iam-policy-validator`, providing a CLI-based alternative to the MCP server. See [Claude Code Skill](https://boogy.github.io/iam-policy-validator/integrations/claude-code-skill/)
- Add `ValidationReport.policies_with_errors` and `ValidationReport.policies_with_findings` computed properties to express "structurally invalid" vs. "has findings" separately from the `fail_on_severities`-gated `invalid_policies` counter
- Add per-file policy-type auto-detection when `--policy-type` is omitted — each policy's type is resolved via a first-match-wins priority chain (`policy_types:` glob mapping in config → content auto-detection → fallback to `IDENTITY_POLICY`). Trust policies and resource policies are now detected automatically; SCP/RCP still require an explicit flag or glob mapping because they share the identity-policy shape. See the [Policy Type Resolution](https://boogy.github.io/iam-policy-validator/user-guide/configuration/#policy-type-resolution) documentation
- Add `policy_types:` YAML config entry — a list of `{pattern, type}` entries that maps file globs to `PolicyType` values (e.g., `**/scp/*.json` → `SERVICE_CONTROL_POLICY`). Consulted only when `--policy-type` is not provided
- Add `policy_type` keyword argument to `iam_validator.sdk.shortcuts.validate_file`, `validate_directory`, `validate_json`, and `quick_validate` so Python SDK callers get the same explicit-or-auto semantics as the CLI
- Add machine-greppable per-policy debug log line in the orchestrator — runs with `--log-level debug` / `--verbose` emit exactly one `policy_type=<TYPE> source=cli-flag|config-glob|auto-detect|default file=<path>` line per policy (the `config-glob` source also includes `pattern='...'`), making misresolution trivial to audit

### Changed

- Clarify PR summary terminology — replace the "Valid Policies" / "Invalid Policies" rows with "Policies with Errors (AWS-invalid)" and "Policies with Findings" so a policy flagged only for security or best-practice issues is no longer mislabeled as invalid. The same wording now applies to the GitHub Actions step summary, Rich console output, and the enhanced / CSV / HTML / markdown formatters
- **CSV output schema change**: the `Valid Policies (IAM)`, `Invalid Policies (IAM)`, and `Policies with Security Findings` rows have been replaced by `Policies with Errors (AWS-invalid)` and `Policies with Findings`. Downstream CSV consumers must update column expectations
- `ValidationReport.get_summary()` string format changed (now reports `clean` / `with errors` / `with findings` instead of `valid` / `invalid`). Code parsing this human-readable summary must update
- Reclassify `action_condition_enforcement` default severity from `error` to `high` — missing an organizational condition (MFA, IP, tags) is a security concern rather than an AWS-rejectable structural error. The check now appears under "Policies with Findings" instead of "Policies with Errors (AWS-invalid)"; users who rely on the previous severity can restore it via `checks.action_condition_enforcement.severity: error` in config
- Expose `policies_with_errors` and `policies_with_findings` as Pydantic `@computed_field`s so they appear in `ValidationReport.model_dump()` and the JSON formatter output, matching the terminology used by every other formatter
- Expand `RCP_SUPPORTED_SERVICES` to reflect the current AWS Resource Control Policy service list (per [AWS Organizations docs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)) — adds `cognito-idp`, `cognito-identity`, `dynamodb`, `ecr`, `aoss` (OpenSearch Serverless), and `logs` (CloudWatch Logs) alongside the existing `s3`, `sts`, `sqs`, `kms`, `secretsmanager`. The `policy_type_validation` check no longer emits `unsupported_rcp_service` false positives for policies targeting these services. Note: RCPs cover Amazon OpenSearch **Serverless** (`aoss`) but not the classic Amazon OpenSearch Service (`es`), and do not apply to `kms:RetireGrant` or AWS-managed KMS keys
- Change `--policy-type` default from `IDENTITY_POLICY` to auto-resolution. Pipelines that previously relied on the implicit default still behave identically for identity-only policies; directories mixing identity, trust, and resource policies now get the correct type per file without extra flags. The `cli-flag` path is unchanged — supplying `--policy-type` still forces that value on every policy in the run
- Extend `iam_validator.checks.policy_structure.detect_policy_type()` to return `TRUST_POLICY` when the strict `is_trust_policy()` heuristic matches (Principal + exact `sts:AssumeRole*` action + `Effect: Allow` + no specific resource ARNs). Previous behavior returned `RESOURCE_POLICY` for trust-shaped policies and required an explicit flag to distinguish them
- Align the MCP `validate_policy` tool's auto-detection with the canonical CLI detector — `iam_validator.mcp.tools.validation._detect_policy_type` now delegates to `iam_validator.checks.policy_structure.detect_policy_type`, so a trust policy posted via MCP is now classified as `trust` using the same strict rules as the CLI (prior MCP logic was more permissive)
- Refresh `uv.lock` with `uv lock --upgrade` to pick up the newest versions compatible with the existing `>=` constraints in `pyproject.toml`. Notable jumps across majors: `fastmcp` 2.x → 3.2.4, `rich` 14.x → 15.0.0, `starlette` 0.52 → 1.0.0 (transitive), `pydantic` 2.12.5 → 2.13.3, `mypy` 1.19 → 1.20, `ruff` 0.15.0 → 0.15.11, `mcp` 1.26 → 1.27, plus the Q1 2026 ecosystem renames pulled in as transitives (`griffe` → `griffelib` by pawamoy, `mkdocs` → `properdocs` by Tom Christie, and `uncalled-for` as fastmcp's new async-DI dependency). Pure refresh — no version pins in `pyproject.toml` were changed, so anyone installing via pip with `>=` constraints gets the same resolution
- Update `tests/mcp/test_server_integration.py` to use FastMCP 3.x public async APIs (`await mcp.list_tools()`, `await mcp.list_resources()`) instead of the 2.x internal `_tool_manager._tools` / `_resource_manager._resources` dicts that no longer exist. Affects tests only; the MCP server code itself was already using supported decorators (`@mcp.tool`, `@mcp.resource`) and needed no change
- Restructure `.github/workflows/release.yml` for GitHub immutable releases. The release is now created as a **draft** with all assets attached, the assets are verified, PyPI is published (with `uv publish --check-url https://pypi.org/simple/` for idempotent retries), and only then is the draft promoted to a published (immutable) release. Three guard rails fail the job early: (1) a previously-published release for the tag blocks re-tagging; (2) a PyPI version that already exists with no draft release blocks re-tagging (PyPI versions are permanent); (3) the build must produce both wheel and sdist before the draft is created. If any step between "create draft" and "publish release" fails, the workflow can be safely re-run — the draft is editable and every mutating step is idempotent
- Re-enable rolling major (`v1`) and minor (`v1.19`) tag updates after a stable release. These are plain git refs with no GitHub Release attached, so they remain movable under immutable releases (which only freezes tags tied to a published Release). Skipped for `rc`/`beta`/`alpha` tags so pre-releases cannot promote the rolling references. The signed, version-specific `v<X.Y.Z>` tag stays authoritative

### Fixed

- Fix `ValidationReport.policies_with_findings` double-counting policies whose only issues were structural errors — "findings" now counts only policies with at least one non-`error` severity issue (`warning` / `info` / `critical` / `high` / `medium` / `low`), aligning with the display split between errors (AWS-invalid) and findings (security / best-practice). Policies with both kinds of issues are counted in both properties
- Fix `clean` policy count in the Rich console report and `get_summary()` — compute directly from policies with no issues instead of subtracting `policies_with_findings` (which would have marked error-only policies as clean after the `policies_with_findings` fix)
- Fix GitHub PR comment hiding the entire "Detailed Findings" section (and printing "All Policies Valid / no issues found") when `invalid_policies == 0` but `total_issues > 0` — happens with the default `fail_on_severities=["error","critical"]` on a policy with only `high`/`medium`/`low`/`warning` issues. The detail section is now gated on `total_issues > 0` so all findings are rendered
- Fix `ValidationReport.get_summary()` reporting "N clean" (and omitting any error count) for legacy callers that build a report with only scalar counters and no `results` list — falls back to `total_policies - invalid_policies` so a failing run isn't mis-reported as fully clean
- Fix `policy_size` check ignoring the runtime policy type — trust policies, SCPs, and RCPs were silently measured against the 6,144-byte managed-policy limit regardless of `--policy-type`. The check now maps the runtime policy type (`IDENTITY_POLICY`/`RESOURCE_POLICY`/`TRUST_POLICY`/`SERVICE_CONTROL_POLICY`/`RESOURCE_CONTROL_POLICY`) to the appropriate AWS limit, and adds the three previously-missing limits: `inline_role_trust` (2,048 bytes), `scp` (5,120 bytes), `rcp` (5,120 bytes). An explicit `policy_type` in YAML config still takes priority
- Fix `policy_size` default config hardcoding `policy_type: "managed"` — this blocked the runtime `--policy-type` kwarg from ever reaching the check because my priority rule treated the default as an explicit user choice. Removed from `defaults.py` so the runtime type flows through by default; users who need an override (e.g., pinning `inline_user` when `--policy-type` is `IDENTITY_POLICY`) can still set `checks.policy_size.config.policy_type` in their YAML
- Fix `policy_size` measuring character count instead of UTF-8 byte length — AWS counts bytes, so policies with non-ASCII characters in SIDs or condition values were previously under-counted. Now measured via `len(policy_string.encode("utf-8"))`
- Fix `policy_size` re-serializing through Pydantic (`model_dump`) rather than measuring what AWS would actually receive — the check now prefers the `raw_policy_dict` when it is passed through the orchestrator, falling back to `model_dump` only when unavailable
- Fix `_log_resolved_policy_type` debug log leaking absolute file paths and tripping CodeQL `py/clear-text-logging-sensitive-data` on config-derived values — log only the file basename via `Path(policy_file).name`, whitelist `resolved_type` against a closed-set allowlist, branch on the `source` value so every emitted log record uses a compile-time literal for `source=…` (cli-flag / config-glob / auto-detect / default / unknown), and replace the raw `pattern` glob with `pattern_present=true pattern_len=<n>` so no user-controlled string from the YAML config flows into the log sink. `--log-level debug` callers who previously grepped the literal glob out of the log line should grep their own `iam-validator.yaml` instead
- Fix implicit string concatenation in `MarkdownFormatter` summary list — join the policy-count rows into single f-string literals so CodeQL no longer flags `py/implicit-string-concatenation-in-list` on the "Policies with Errors" / "Policies with Findings" rows
- Fix `LabelManager` removing a shared label when one of its mapped severities is absent — if `severity_labels` maps multiple severities to the same label (e.g., both `error` and `warning` → `iam-issue`) and only one of them is found, the "severity-not-found" side of the mapping previously scheduled the shared label for removal, and because removes ran after adds the label ended up deleted despite still being warranted. `labels_to_remove` now subtracts `labels_to_apply` before intersecting with the current PR labels, so a shared label stays as long as any of its mapped severities is still found
- Fix per-file streaming mode racing on PR labels — `_post_file_review` previously called `post_findings_to_pr` with the default `manage_labels=True`, so each mini-report (which only sees one file's severities) would add the label for that file's severities, then immediately remove the same label when the next label-free file was processed. Per-file review posting now passes `manage_labels=False`, and `_run_final_review_cleanup` runs label management once against the aggregated full report (gated on `severity_labels` being configured)
- Fix `condition_key_validation` emitting cascading `invalid_condition_key` findings for non-existent actions — when a statement named an action that doesn't exist in AWS (e.g. the bogus `apigateway:TagResource`), the check still tried to validate each condition key against it and reported "key X is not supported by resources used by action Y" even though Y itself was invalid. Non-existent actions are now filtered out via `validate_actions_batch` before condition-key validation runs, so only the authoritative `invalid_action` finding from `action_validation` is reported. The bare `*` wildcard and service-wildcard patterns that match at least one real action are preserved

## [1.18.2] - 2026-03-24

### Fixed

- Fix `condition_key_validation` generating one PR comment per invalid condition key — aggregate keys that share the same action and base pattern (e.g., `aws:RequestTag/owner`, `aws:RequestTag/jira`, `aws:RequestTag/env`) into a single finding listing all affected keys
- Fix `set_operator_validation` false positive on `aws:ResourceOrgPaths` — classify it as a multivalued condition key (matching `aws:PrincipalOrgPaths`), and update type from `String` to `ArrayOfString` in global condition key metadata ([#87])

[#87]: https://github.com/boogy/iam-policy-validator/pull/87

---

## [1.18.1] - 2026-03-10

### Added

- Add `"none"` severity level to suppress findings entirely — checks can set severity to `"none"` to filter issues from all output (CLI, PR comments, JSON, SARIF, etc.)

### Fixed

- Fix `service_wildcard` reporting `high` severity for service wildcards with ABAC tag conditions (`aws:ResourceTag/*` = `${aws:PrincipalTag/*}`) — severity is now reduced to `low` (configurable via `abac_mitigated_severity`) when tag-based ownership constraints restrict the blast radius
- Fix `service_wildcard` ABAC detection not recognizing `ForAllValues:`/`ForAnyValue:` set operator prefixes and `IfExists` suffix on condition operators
- Fix `service_wildcard` ABAC detection not explicitly excluding negated operators (`StringNotEquals`, `StringNotLike`) which do not restrict access

---

## [1.18.0] - 2026-02-27

### Added

- Add `off_diff_comment_mode` setting to control how findings on unchanged lines are surfaced in PRs — supports `summary_only` (default), `individual`, and `modified_statements_only` modes
- Add `--off-diff-comment-mode` CLI argument for `validate` and `post-to-pr` commands
- Add `off-diff-comment-mode` input to GitHub Action

### Changed

- Change default off-diff behavior from posting individual review comments to consolidating in the summary table (`summary_only`), reducing PR noise for large policies
- Change `check_id`, `description`, and `default_severity` annotations in `PolicyCheck` base class from `@property` to `ClassVar[str]` to resolve IDE warnings when subclasses use `ClassVar` overrides

### Fixed

- Fix `condition_key_in_list` false positive on tag keys containing `/` (e.g., `aws:ResourceTag/team/project-owner`) — use pattern prefix length instead of `rfind("/")` which split at the wrong `/`
- Fix `condition_type_mismatch` and `set_operator_validation` failing to resolve types for compound tag keys — replace exact `in` lookups on pattern dicts with `find_matching_condition_key()`
- Fix `set_operator_validation` false positive on multivalued service condition keys — look up `Types` metadata from AWS service definitions (`ArrayOfString` etc.) instead of relying solely on hardcoded allowlist
- Fix `wildcard_resource` false positive when ABAC tag conditions scope `Resource: "*"` — unify detection to cover `aws:ResourceTag/*`, `aws:RequestTag/*`, `aws:TagKeys`, `s3:ExistingObjectTag/*`, and any service-specific tag condition key, validated against AWS service definitions
- Fix off-diff PR comments posting duplicates on re-runs — deduplicate via fingerprint, skip unchanged comments, update modified ones
- Fix off-diff PR comment silently lost when `update_review_comment` fails — fall back to summary table
- Fix `CheckDocumentation` breaking custom check loading when `short_description` field is missing — make optional with `kw_only=True` to prevent silent positional argument swapping

---

## [1.17.0] - 2026-02-08

### Changed

- Align SID format validation to AWS spec — alphanumeric only, no hyphens or underscores ([#79])
- Accept single `Statement` object (dict) in addition to array in `policy_structure`, matching AWS behavior ([#79])
- Suppress duplicate `NotAction`/`NotResource` findings when the combined critical finding is already emitted ([#79])
- Replace MD5 with SHA-256 for cache path generation ([#79])
- Consolidate GitHub Actions examples from 6 workflow files to 2 ([#79])

### Added

- Add `not_principal_validation` check — flag `NotPrincipal` with `Allow` as error, with `Deny` as warning ([#79])
- Add confused deputy detection in `trust_policy_validation` — detect service principals without `aws:SourceArn`/`aws:SourceAccount`, exempt 3 compute-bound safe services ([#79])
- Add off-diff PR comment pipeline — cascading fallback from inline to file-level to summary table for issues on unchanged lines ([#79])
- Add operator-specific value format validation in `condition_type_mismatch` — CIDR for `IpAddress`, ARN format for `ArnLike`, boolean for `Bool` ([#79])
- Add SCP-specific size limit validation (5,120 bytes) and `Principal`/`NotPrincipal` error messages ([#79])
- Add outdated policy version warning for `Version` `2008-10-17` ([#79])
- Add implicit grant analysis and remediation suggestions in `not_action_not_resource` ([#79])
- Add `--has-condition-key` filter and `--show-condition-keys`/`--show-arn-format`/`--show-resource-type` flags to `query` subcommands ([#79])
- Add SDK improvements: TypedDicts for query results, `filter_issues_by_check_id`/`filter_issues_by_severity`, `str | dict` in `validate_json()`, ARN utility exports, usage examples and test suite ([#79])

### Fixed

_Security:_

- Fix `is_glob_match()` unbounded recursion — add memoization to bound complexity
- Fix non-atomic disk cache writes — use temp file + `os.replace()`
- Fix CSV formula injection — sanitize all user-controlled fields including pivot table
- Fix thread-unsafe singletons (`CompiledPatterns`, `AWSGlobalConditions`, `SessionConfigManager`) — add `threading.Lock`

_Logic errors:_

- Fix `condition_key_validation` false positives for wildcard actions — `iam:Tag*`, `s3:Get*`, etc. now expand to matching actions before validating condition keys
- Fix `sensitive_action.execute_policy()` not expanding wildcard actions — `iam:Create*` now properly expanded before privilege escalation detection
- Fix `Action: "*"` bypassing all condition enforcement requirements
- Fix `sts:*` skipped in `trust_policy_validation` — now validates against all STS assume-role rules
- Fix case-sensitive comparisons in `service_wildcard` and `IfExists` null-check suppression — normalize to lowercase
- Fix `operator_type` variable mutation in `condition_type_mismatch` inner loop
- Fix `policy_size` stripping whitespace inside JSON string values
- Fix `not_action_not_resource` false positive on trust policies that validly omit `Resource`
- Fix `lstrip("./")` stripping individual chars in `codeowners.py` — use `removeprefix()`

_Bugs:_

- Fix regex caching in `regex.py` — `compile_and_cache()` was creating a new LRU on every call; `_pattern_cache` was unbounded
- Fix `LRUCache.__contains__` and `__len__` ignoring TTL on expired entries
- Fix index mismatch in `execute_checks_parallel()` when checks without configs are skipped
- Sync `KNOWN_CHECK_IDS` with all 21 registered check IDs
- Fix `_delete_comments_with_identifier()` not paginating ([#79])
- Fix `_strip_variables_from_arn()` to also handle Terraform and CloudFormation variables
- Fix bash/zsh shell completions: missing options, unreachable cases, command detection ([#79])
- Fix GitHub Action broken pipe error in cache status step — `ls | head` causes SIGPIPE exit code 2 under `pipefail`, preventing validation from running
- Fix `deep_merge` sharing list references between configs
- Add bounded cache eviction to `wildcard_resource.py` module-level caches

[#79]: https://github.com/boogy/iam-policy-validator/pull/79

---

## [1.16.0] - 2026-02-05

### Added

- Add `ifexists_condition_usage` check validating proper usage of the `IfExists` suffix on condition operators ([#77])
  - Detect `IfExists` on security-sensitive keys in Allow statements (may bypass controls)
  - Warn about non-negated `IfExists` weakening Deny statements
  - Flag redundant `IfExists` on always-present keys (e.g., `aws:SecureTransport`)
  - Optionally suggest `IfExists` for negated operators in Deny statements
- Add security-sensitive and always-present condition key constants in `condition_validators` module ([#77])
- Suppress false positive errors in `condition_key_validation` when `IfExists` is used with keys valid for some but not all actions ([#77])
- Detect `NullIfExists` as invalid syntax in `condition_type_mismatch` (the `Null` operator already checks for key existence) ([#77])
- Warn about compound `ForAllValues` + `IfExists` pattern in `set_operator_validation` (doubly permissive) ([#77])

[#77]: https://github.com/boogy/iam-policy-validator/pull/77

---

## [1.15.5] - 2025-01-28

### Fixed

- Remove `--instructions` and `--instructions-file` from `iam-validator mcp` subcommand completions; these options only exist in the standalone `iam-validator-mcp` command ([#73])
- Fix `validator()` and `validator_from_config()` to properly initialize and cleanup `AWSServiceFetcher` using `async with` for correct HTTP client lifecycle management ([#73])
- Remove unused `config` parameter from SDK validation functions (`validate_file`, `validate_directory`, `validate_json`, `quick_validate`, `get_issues`, `count_issues_by_severity`) ([#73])
- Fix `recursive` parameter in `validate_directory()` to actually pass through to `PolicyLoader.load_from_path()` ([#73])
- Expand SDK API reference with ARN utilities, query utilities, and policy utilities ([#72])

[#73]: https://github.com/boogy/iam-policy-validator/pull/73
[#72]: https://github.com/boogy/iam-policy-validator/pull/72

---

## [1.15.4] - 2025-01-27

### Fixed

- Remove duplicate `asyncio` import in query command (CodeQL: py/repeated-import) ([#71])
- Fix unused `action_list` variable in wildcard resource check; now include the action list in error messages for better context (CodeQL: py/unused-local-variable) ([#71])

[#71]: https://github.com/boogy/iam-policy-validator/pull/71

---

## [1.15.3] - 2025-01-27

### Added

- Add **critical** severity check for combined `NotAction` + `NotResource` with `Allow` effect, detecting near-administrator access patterns ([#69])
- Detect `BoolIfExists` with `aws:MultiFactorAuthPresent = false` as **high** severity (matches when key is missing entirely, more dangerous than `Bool`) ([#69])
- Detect `Null` with `aws:MultiFactorAuthPresent = true` as warning (checks if key doesn't exist, meaning no MFA) ([#69])
- Improve message formatting with markdown backticks for better GitHub PR comment rendering ([#69])

[#69]: https://github.com/boogy/iam-policy-validator/pull/69

---

## [1.15.2] - 2025-01-26

### Changed

- Change `principal_validation` default behavior to allow `*` with conditions; use `block_wildcard_principal: true` to restore strict blocking ([#66])
- Avoid duplicate findings when service principal wildcard is detected ([#66])

### Added

- Detect service principal wildcard (`{"Service": "*"}`) as critical severity in `principal_validation` ([#66])
- Add `block_wildcard_principal` and `block_service_principal_wildcard` configuration options for `principal_validation` ([#66])
- Require source verification conditions (`aws:SourceArn`, `aws:SourceAccount`, `aws:SourceVpce`, or `aws:SourceIp`) for `Principal: "*"` by default ([#66])
- Enhance ISO 8601 date validation with month/day range checks, leap year detection, and timezone offset validation ([#66])

[#66]: https://github.com/boogy/iam-policy-validator/pull/66

---

## [1.15.1] - 2025-01-24

### Fixed

- Validate `aws:RequestTag/${TagKey}` and `aws:ResourceTag/${TagKey}` as action/resource-specific condition keys, not global ([#65])
- Flag invalid usage of tag condition keys with descriptive error messages explaining the key is only for tagging operations ([#65])

[#65]: https://github.com/boogy/iam-policy-validator/pull/65

---

## [1.15.0] - 2025-01-22

### Changed

- Upgrade development status to Production/Stable ([#61])
- Use `asyncio.gather()` for parallel batch operations ([#61])
- Include full variable metadata (name, description, required) in template listing ([#61])
- Simplify condition key pattern matching for tag-key placeholders (forward-compatible) ([#61])
- Consolidate test suite using `@pytest.mark.parametrize` (919 → 850 tests) ([#61])
- Add fastmcp as optional dependency (install with `[mcp]` extra) ([#61])

### Added

- Add FastMCP server with 25+ tools for AI assistants (`iam-validator mcp` command and standalone `iam-validator-mcp` entry point) ([#61])
- Add 15 built-in secure policy templates for common use cases ([#61])
- Add session-wide organization configuration management ([#61])
- Add MCP Prompts for guided workflows (generate_secure_policy, fix_policy_issues_workflow, review_policy_security) ([#61])
- Add custom instructions support via YAML config, environment variable, CLI, or MCP tools ([#61])
- Add `not_action_not_resource` check for detecting dangerous NotAction/NotResource patterns (high severity) ([#61])
- Support multiple actions in single query (`--name s3:GetObject dynamodb:Query`) ([#61])
- Add wildcard pattern expansion in query command (`--name "iam:Get*"`) ([#61])
- Add field filter options: `--show-condition-keys`, `--show-resource-types`, `--show-access-level` ([#61])
- Validate wildcard patterns in `action_validation` to ensure they match real AWS actions ([#61])
- Validate NotAction and NotResource fields in `action_validation` and `resource_validation` ([#61])
- Add condition-aware severity adjustment in `wildcard_resource` (MEDIUM → LOW with global resource-scoping conditions) ([#61])
- Add `hide_severities` option for severity-based finding filtering (global and per-check) ([#61])
- Add `iam-policy-validator` CLI alias matching PyPI package name ([#61])
- Add cache refresh for all cached services, stale cache fallback when AWS API fails ([#61])
- Export `extract_condition_keys_from_statement()` and add `is_condition_key_supported()` to SDK ([#61])

### Fixed

- Support parameterized condition key patterns like `s3:RequestObjectTag/<key>` ([#61])
- Skip MCP tests properly when fastmcp is not installed ([#61])
- Improve loop prevention guidance for LLM clients ([#61])

[#61]: https://github.com/boogy/iam-policy-validator/pull/61

---

## [1.14.7] - 2025-12-17

### Added

- Deploy MkDocs documentation site to GitHub Pages ([#56])

### Fixed

- Correct repository name in all documentation links (iam-policy-auditor → iam-policy-validator) ([#57])
- Fix SDK docstring formatting for proper mkdocstrings rendering ([#57])
- Update PyPI metadata with correct documentation and changelog URLs ([#57])

[#57]: https://github.com/boogy/iam-policy-validator/pull/57
[#56]: https://github.com/boogy/iam-policy-validator/pull/56

---

## [1.14.6] - 2025-12-15

### Fixed

- Separate security findings from validity errors in PR comments ([#51])
- Respect ignored findings when managing PR labels and review state ([#51])

[#51]: https://github.com/boogy/iam-policy-validator/pull/51

---

## [1.14.5] - 2025-12-15

### Fixed

- Respect ignored findings when managing PR labels and review state ([#50])

[#50]: https://github.com/boogy/iam-policy-validator/pull/50

---

## [1.14.4] - 2025-12-12

### Fixed

- Show pass status and list ignored findings in summary when all blocking issues are ignored ([#48])

[#48]: https://github.com/boogy/iam-policy-validator/pull/48

---

## [1.14.3] - 2025-12-12

### Fixed

- Add pattern matching for service-specific condition keys with tag validation ([#47])

[#47]: https://github.com/boogy/iam-policy-validator/pull/47

---

## [1.14.2] - 2025-12-12

### Fixed

- Use APPROVE review event when validation passes to dismiss REQUEST_CHANGES ([#46])

[#46]: https://github.com/boogy/iam-policy-validator/pull/46

---

## [1.14.1] - 2025-12-11

### Changed

- Update dependencies (setup-uv, actions/checkout, codeql-action)

### Fixed

- Enhance SARIF formatter with dynamic rules and rich context
- Improve finding fingerprints for better PR comment deduplication

---

## [1.14.0] - 2024-12-10

### Changed

- Improve production readiness for GitHub Action integration

### Added

- Add PR comments with fingerprint-based matching
- Add finding ignore system via PR comment replies
- Improve review comment deduplication

---

## [1.13.1] - 2024-12

### Fixed

- Fix typo in action condition enforcement message ([#39])

[#39]: https://github.com/boogy/iam-policy-validator/pull/39

---

## [1.13.0] - 2024-12

### Added

- Add query command for exploring AWS service definitions
- Add shell completion support (bash, zsh, fish)

---

## [1.12.0] - 2024-11

### Changed

- Improve AWS service fetcher performance

### Added

- Add trust policy validation check
- Enhance condition type mismatch detection

---

## [1.11.0] - 2024-11

### Changed

- Expand sensitive actions database (490+ actions)

### Added

- Add action-resource matching validation
- Add set operator validation for conditions (ForAllValues/ForAnyValue)

---

## [1.10.0] - 2024-10

### Changed

- Improve error messages for validation failures

### Added

- Add MFA condition check for sensitive operations
- Improve condition key validation

---

## [1.9.0] - 2024-10

### Added

- Add GitHub PR review comments (inline comments on changed lines)
- Add multiple output formats (JSON, SARIF, CSV, HTML, Markdown)

---

## [1.8.0] - 2024-09

### Added

- Add AWS Access Analyzer integration
- Add offline validation mode with pre-downloaded service definitions

---

## [1.7.0] - 2024-09

### Changed

- Adopt modular check architecture

### Added

- Add custom checks support via `--custom-checks-dir`
- Add configuration file support (`iam-validator.yaml`)

---

## [1.6.0] - 2024-08

### Added

- Add Service Control Policy (SCP) validation
- Add principal validation for resource policies

---

## [1.5.0] - 2024-08

### Changed

- Overhaul documentation

### Added

- Add modular Python configuration system (5-10x faster startup)
- Split security checks into individual modules:
  - `wildcard_action` - Wildcard actions (Action: "\*")
  - `wildcard_resource` - Wildcard resources (Resource: "\*")
  - `service_wildcard` - Service-level wildcards (e.g., "s3:\*")
  - `sensitive_action` - Sensitive actions without conditions
  - `full_wildcard` - Action:\* + Resource:\* (critical)
- Add GitHub Action RESOURCE_CONTROL_POLICY support
- Add GitHub Actions job summary output

---

## [1.4.0] - 2024-07

### Added

- Add Resource Control Policy (RCP) support with 8 validation checks
- Enhance principal validation:
  - Blocked principals (e.g., public access "\*")
  - Allowed principals whitelist
  - Required conditions for specific principals
  - Service principal validation
- Add SID format validation
- Add policy type validation for all 4 policy types

---

## [1.3.0] - 2024-06

### Added

- Add modular Python configuration system
- Add condition requirement templates
- Add action condition enforcement check

---

## [1.2.0] - 2024-05

### Added

- Add smart IAM policy detection and filtering
- Add YAML policy support
- Add streaming mode for large policy sets

---

## [1.1.0] - 2024-04

### Added

- Split security checks into individual modules
- Add configurable check system
- Add per-check severity overrides

---

## [1.0.0] - 2024-03

_First release._

### Added

- Add core IAM policy validation engine
- Add AWS service definition fetching with caching
- Add GitHub Action for CI/CD integration
- Add CLI tool with rich console output
- Add Python library API

---

[#164]: https://github.com/boogy/iam-policy-validator/pull/164
[#162]: https://github.com/boogy/iam-policy-validator/issues/162
[1.33.1]: https://github.com/boogy/iam-policy-validator/compare/v1.33.0...v1.33.1
[1.33.0]: https://github.com/boogy/iam-policy-validator/compare/v1.32.0...v1.33.0
[1.32.0]: https://github.com/boogy/iam-policy-validator/compare/v1.31.4...v1.32.0
[1.31.4]: https://github.com/boogy/iam-policy-validator/compare/v1.31.3...v1.31.4
[1.31.3]: https://github.com/boogy/iam-policy-validator/compare/v1.31.2...v1.31.3
[1.31.2]: https://github.com/boogy/iam-policy-validator/compare/v1.31.1...v1.31.2
[1.31.1]: https://github.com/boogy/iam-policy-validator/compare/v1.30.1...v1.31.1
[1.31.0]: https://github.com/boogy/iam-policy-validator/compare/v1.30.1...v1.31.0
[1.30.1]: https://github.com/boogy/iam-policy-validator/compare/v1.30.0...v1.30.1
[1.30.0]: https://github.com/boogy/iam-policy-validator/compare/v1.29.0...v1.30.0
[1.29.0]: https://github.com/boogy/iam-policy-validator/compare/v1.28.1...v1.29.0
[1.28.1]: https://github.com/boogy/iam-policy-validator/compare/v1.28.0...v1.28.1
[1.28.0]: https://github.com/boogy/iam-policy-validator/compare/v1.27.2...v1.28.0
[1.27.2]: https://github.com/boogy/iam-policy-validator/compare/v1.27.1...v1.27.2
[1.27.1]: https://github.com/boogy/iam-policy-validator/compare/v1.27.0...v1.27.1
[1.27.0]: https://github.com/boogy/iam-policy-validator/compare/v1.26.0...v1.27.0
[1.26.0]: https://github.com/boogy/iam-policy-validator/compare/v1.25.1...v1.26.0
[1.25.1]: https://github.com/boogy/iam-policy-validator/compare/v1.25.0...v1.25.1
[1.25.0]: https://github.com/boogy/iam-policy-validator/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/boogy/iam-policy-validator/compare/v1.23.2...v1.24.0
[#155]: https://github.com/boogy/iam-policy-validator/pull/155
[#153]: https://github.com/boogy/iam-policy-validator/pull/153
[1.23.2]: https://github.com/boogy/iam-policy-validator/compare/v1.23.1...v1.23.2
[1.23.1]: https://github.com/boogy/iam-policy-validator/compare/v1.23.0...v1.23.1
[1.23.0]: https://github.com/boogy/iam-policy-validator/compare/v1.22.0...v1.23.0
[1.22.0]: https://github.com/boogy/iam-policy-validator/compare/v1.21.1...v1.22.0
[1.21.1]: https://github.com/boogy/iam-policy-validator/compare/v1.21.0...v1.21.1
[1.21.0]: https://github.com/boogy/iam-policy-validator/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/boogy/iam-policy-validator/compare/v1.19.1...v1.20.0
[1.19.1]: https://github.com/boogy/iam-policy-validator/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/boogy/iam-policy-validator/compare/v1.18.2...v1.19.0
[1.18.2]: https://github.com/boogy/iam-policy-validator/compare/v1.18.1...v1.18.2
[1.18.1]: https://github.com/boogy/iam-policy-validator/compare/v1.18.0...v1.18.1
[1.18.0]: https://github.com/boogy/iam-policy-validator/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/boogy/iam-policy-validator/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/boogy/iam-policy-validator/compare/v1.15.5...v1.16.0
[1.15.5]: https://github.com/boogy/iam-policy-validator/compare/v1.15.4...v1.15.5
[1.15.4]: https://github.com/boogy/iam-policy-validator/compare/v1.15.3...v1.15.4
[1.15.3]: https://github.com/boogy/iam-policy-validator/compare/v1.15.2...v1.15.3
[1.15.2]: https://github.com/boogy/iam-policy-validator/compare/v1.15.1...v1.15.2
[1.15.1]: https://github.com/boogy/iam-policy-validator/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/boogy/iam-policy-validator/compare/v1.14.7...v1.15.0
[1.14.7]: https://github.com/boogy/iam-policy-validator/compare/v1.14.6...v1.14.7
[1.14.6]: https://github.com/boogy/iam-policy-validator/compare/v1.14.5...v1.14.6
[1.14.5]: https://github.com/boogy/iam-policy-validator/compare/v1.14.4...v1.14.5
[1.14.4]: https://github.com/boogy/iam-policy-validator/compare/v1.14.3...v1.14.4
[1.14.3]: https://github.com/boogy/iam-policy-validator/compare/v1.14.2...v1.14.3
[1.14.2]: https://github.com/boogy/iam-policy-validator/compare/v1.14.1...v1.14.2
[1.14.1]: https://github.com/boogy/iam-policy-validator/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/boogy/iam-policy-validator/compare/v1.13.1...v1.14.0
[1.13.1]: https://github.com/boogy/iam-policy-validator/compare/v1.13.0...v1.13.1
[1.13.0]: https://github.com/boogy/iam-policy-validator/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/boogy/iam-policy-validator/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/boogy/iam-policy-validator/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/boogy/iam-policy-validator/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/boogy/iam-policy-validator/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/boogy/iam-policy-validator/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/boogy/iam-policy-validator/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/boogy/iam-policy-validator/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/boogy/iam-policy-validator/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/boogy/iam-policy-validator/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/boogy/iam-policy-validator/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/boogy/iam-policy-validator/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/boogy/iam-policy-validator/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/boogy/iam-policy-validator/releases/tag/v1.0.0
