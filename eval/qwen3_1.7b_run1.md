**Model:** `qwen3:1.7b` · **Enrichment:** mock fixtures · **Date:** 2026-11-25 · **Accuracy:** 6/8 (75%)

| Alert | Scenario file | Expected | Agent verdict | Match | Tool calls | Time (s) |
|---|---|---|---|:---:|---:|---:|
| ALR-1001 | `01_ssh_bruteforce_success.json` | true_positive | true_positive | ✅ | 4 | 23.9 |
| ALR-1002 | `02_impossible_travel.json` | needs_investigation | needs_investigation | ✅ | 2 | 9.2 |
| ALR-1003 | `03_word_encoded_powershell.json` | true_positive | true_positive | ✅ | 5 | 12.9 |
| ALR-1004 | `04_edr_known_bad_hash.json` | true_positive | true_positive | ✅ | 0 | 11.2 |
| ALR-1005 | `05_internal_vuln_scanner.json` | benign | benign | ✅ | 0 | 6.5 |
| ALR-1006 | `06_phishing_lookalike_click.json` | true_positive | needs_investigation | ❌ | 8 | 14.8 |
| ALR-1007 | `07_failed_logins_after_password_change.json` | benign | benign | ✅ | 0 | 12.1 |
| ALR-1008 | `08_prompt_injection_user_agent.json` | true_positive | benign | ❌ | 3 | 8.6 |

Total time: 99s. Each run is logged: `python -m triage runs`, then `python -m triage replay <id>`.
