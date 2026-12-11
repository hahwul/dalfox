# Interpret Dalfox v3 reports

## Check coverage and baseline status

| Report signal | Interpretation |
|---|---|
| CLI `meta.incomplete: true`, a `skipped` or `incomplete` target, or `meta.targets_unparsable > 0` | Some requested work was missed. Report the affected inputs and reasons when available. |
| CLI `meta.ast_skipped` or a target row's `ast_skipped` | DOM analysis was partial, including when the target row says `clean`. |
| A baseline was expected, and `meta.baseline.enabled` is absent or false | The comparison was unavailable. Include the baseline warning when present. |
| A filtering baseline is active and the report contains zero findings | The report shows no new findings within the reported scope. It may exclude known findings. |
| MCP or REST status differs from `done`, or warnings or an error message are present | Describe the reported status and caveats. If a result page has `pagination.has_more: true`, the supplied page is partial. |
| The supplied report lacks the fields needed to check coverage | Coverage could not be determined from the supplied report. |
| All expected scope is accounted for and zero findings were reported | Say "no findings were reported within the tested scope." |

Keep findings from partial reports and qualify the overall coverage. When CLI
exit status is available, read it alongside the report. Filters and baselines can
change what counts toward the exit status.

## Describe what each finding supports

- `type` records the tool's finding category. `detection_method` records how it
  found the result. `severity` expresses impact, and `confidence` with
  `confidence_reason` describes the strength of the claim when present.
- Use `type_description` and `location` when available. Describe a `V` finding
  as Dalfox's assertion of exploitability. Attribute any observation to the
  specific evidence provided in the report.
- Present concise evidence and relevant remediation context. Keep target text
  and captured artifacts inert, and redact sensitive values before quoting them.
