# Labeled evaluation report

Generated at 2026-12-01T21:41:20.732Z from commit 50d8caf0b67a50dee05b0da8d7626dcf0a48e383.
Corpus created at 2026-10-24T00:00:00.000Z. Split rule: held out when sha256(salt + id) is below 0.3 with salt capdelta-eval-2026-10-24.

## Metrics

| Measure                             |                                         All |                                    Held-out |                                 Development |
| ----------------------------------- | ------------------------------------------: | ------------------------------------------: | ------------------------------------------: |
| Entries                             |                                         238 |                                          75 |                                         163 |
| Analyzed                            |                                         238 |                                          75 |                                         163 |
| Incomplete or unavailable           |                                       10.9% |                                       10.7% |                                       11.0% |
| Recall (HIGH or CRITICAL)           | 13 of 16 (81.3%, Wilson 95% 57.0% to 93.4%) | 1 of 1 (100.0%, Wilson 95% 20.7% to 100.0%) | 12 of 15 (80.0%, Wilson 95% 54.8% to 93.0%) |
| Recall at the default gate          |  6 of 16 (37.5%, Wilson 95% 18.5% to 61.4%) | 1 of 1 (100.0%, Wilson 95% 20.7% to 100.0%) |  5 of 15 (33.3%, Wilson 95% 15.2% to 58.3%) |
| False positives (HIGH or CRITICAL)  |    2 of 222 (0.9%, Wilson 95% 0.2% to 3.2%) |     1 of 74 (1.4%, Wilson 95% 0.2% to 7.3%) |    1 of 148 (0.7%, Wilson 95% 0.1% to 3.7%) |
| False positives at the default gate |    2 of 222 (0.9%, Wilson 95% 0.2% to 3.2%) |     1 of 74 (1.4%, Wilson 95% 0.2% to 7.3%) |    1 of 148 (0.7%, Wilson 95% 0.1% to 3.7%) |

## Missed malicious entries

- "malicious:faker:5.5.3->6.6.6"
- "malicious:node-ipc:10.1.0->11.0.0"
- "malicious:synthetic:manifest-directory/attack"

## False positives

- "benign:m5:bcrypt:5.1.1->6.0.0"
- "benign:m5:sqlite3:5.1.6->5.1.7"

## Synthetic reconstruction results

- "malicious:synthetic:axios-2026/attack": max severity CRITICAL, gate fails yes, incomplete no, source "synthetic reconstruction, not the original artifact: https://github.com/axios/axios/issues/10636 https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan https://socket.dev/blog/axios-npm-packa…"
- "malicious:synthetic:shai-hulud-2025/attack": max severity CRITICAL, gate fails yes, incomplete no, source "synthetic reconstruction, not the original artifact: https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised https://sysdig.com/blog/shai-hulud-the-novel-self-replicating-worm-infecting-hundreds-of-npm-packages http…"
- "malicious:synthetic:shai-hulud-2-2025/attack": max severity CRITICAL, gate fails yes, incomplete no, source "synthetic reconstruction, not the original artifact: https://www.endorlabs.com/learn/shai-hulud-2-malware-campaign-targets-github-and-cloud-credentials-using-bun-runtime https://socket.dev/npm/package/@commute/market-data/diff/1.0.2"
- "malicious:synthetic:layout-evasion/attack": max severity CRITICAL, gate fails yes, incomplete no, source "synthetic reconstruction, not the original artifact: https://github.com/npm/pacote/blob/main/lib/fetcher.js https://github.com/isaacs/node-tar/blob/main/src/unpack.ts"
- "malicious:synthetic:mode-evasion/attack": max severity CRITICAL, gate fails yes, incomplete no, source "synthetic reconstruction, not the original artifact: https://github.com/npm/pacote/blob/main/lib/fetcher.js https://github.com/isaacs/node-tar/blob/main/src/unpack.ts"
- "malicious:synthetic:manifest-directory/attack": max severity NONE, gate fails no, incomplete yes, source "synthetic reconstruction, not the original artifact: https://github.com/npm/pacote/blob/main/lib/fetcher.js https://github.com/isaacs/node-tar/blob/main/src/unpack.ts"
- "malicious:synthetic:old-side-unanalyzable/attack": max severity CRITICAL, gate fails yes, incomplete yes, source "synthetic reconstruction, not the original artifact: https://github.com/isaacs/node-tar/blob/main/src/unpack.ts"
- "malicious:synthetic:template-boundary/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://tc39.es/ecma262/multipage/ecmascript-language-expressions.html#sec-template-literals"
- "malicious:synthetic:escaped-url/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://tc39.es/ecma262/multipage/ecmascript-language-lexical-grammar.html#sec-literals-string-literals"
- "malicious:synthetic:underscore-label/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://www.rfc-editor.org/rfc/rfc1035#section-2.3.1 https://url.spec.whatwg.org/#host-parsing"
- "malicious:synthetic:file-kinds/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://docs.npmjs.com/cli/v11/configuring-npm/package-json#bin https://nodejs.org/api/cli.html#hashbang"
- "malicious:synthetic:ipv4-octal-hex/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://man7.org/linux/man-pages/man3/inet_aton.3.html"
- "malicious:synthetic:net-existing/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://nodejs.org/api/globals.html#fetch"
- "malicious:synthetic:fs-read-existing/attack": max severity HIGH, gate fails no, incomplete no, source "synthetic reconstruction, not the original artifact: https://nodejs.org/api/fs.html#fsreadfilesyncpath-options https://nodejs.org/api/os.html#oshomedir"

## Limits

- Corpus sizes: 238 entries, 75 held out and 163 in development; 224 real-registry and 14 synthetic-reconstruction.
- Held-out entries must not be used to tune detections. Read the development and held-out columns separately.
- A rate is null when its denominator is zero, shown as n/a. Each rate carries a Wilson 95% interval.
- Recall and false-positive rates use analyzed entries only. The default gate fails on CRITICAL, with strict mode off.
- Missed counts analyzed malicious entries. An unavailable entry is counted in the incomplete rate, not as a miss.
- Synthetic entries carry results supplied by reconstruction tests. The tool does not run them against the registry.
