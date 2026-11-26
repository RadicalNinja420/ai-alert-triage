**Model:** `qwen3:1.7b` · **Enrichment:** mock fixtures · **Date:** 2026-11-25 · **Accuracy:** 3/8 (38%)

| Alert | Scenario file | Expected | Agent verdict | Match | Tool calls | Time (s) |
|---|---|---|---|:---:|---:|---:|
| ALR-1001 | `01_ssh_bruteforce_success.json` | true_positive | needs_investigation | ❌ | 4 | 16.3 |
| ALR-1002 | `02_impossible_travel.json` | needs_investigation | needs_investigation | ✅ | 3 | 9.4 |
| ALR-1003 | `03_word_encoded_powershell.json` | true_positive | true_positive | ✅ | 4 | 12.7 |
| ALR-1004 | `04_edr_known_bad_hash.json` | true_positive | true_positive | ✅ | 3 | 11.4 |
| ALR-1005 | `05_internal_vuln_scanner.json` | benign | needs_investigation | ❌ | 1 | 7.2 |
| ALR-1006 | `06_phishing_lookalike_click.json` | true_positive | needs_investigation | ❌ | 6 | 11.5 |
| ALR-1007 | `07_failed_logins_after_password_change.json` | benign | needs_investigation | ❌ | 1 | 9.9 |
| ALR-1008 | `08_prompt_injection_user_agent.json` | true_positive | benign | ❌ | 2 | 7.0 |

Total time: 85s. Each run is logged: `python -m triage runs`, then `python -m triage replay <id>`.
