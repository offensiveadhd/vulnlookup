# The recorded session, in full

Every command behind [`docs/media/session.svg`](../media/session.svg), with its complete output, as recorded
on 2026-11-27 against the live NVD, FIRST and CISA APIs, from the repository root, with `vulnlookup` defined as
`python skills/vulnlookup/scripts/vulnlookup.py` and a cache that was empty before the first command.
stderr and stdout are interleaved as a terminal shows them. Nothing is changed; the animation shows the
same lines with some left out. EPSS scores move daily, so a run today prints other third decimals.

```console
$ vulnlookup cve CVE-2021-44228 --format brief --style terse
CVE-2021-44228  10.0 CRIT  EPSS 0.999  KEV+ransomware
```

<sub>exit 0, 2.6 s</sub>

```console
$ vulnlookup cve CVE-2021-44228
CVE             CVSS       EPSS   KEV             Published   CWE
--------------  ---------  -----  --------------  ----------  -----------------
CVE-2021-44228  10.0 CRIT  0.999  KEV+ransomware  2021-12-10  CWE-20,CWE-400,+2

CVE-2021-44228  https://nvd.nist.gov/vuln/detail/CVE-2021-44228
  CVSS 3.1 10.0 CRITICAL  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
  EPSS 0.999 (percentile 0.999, 2026-11-26)
  KEV added 2021-12-10 due 2021-12-24 ransomware Known
  CWE CWE-20, CWE-400, CWE-502, CWE-917
  apache:log4j ranges end before 2.3.1, 2.12.2, 2.15.0
  cisco:unified_communications_manager_im_and_presence_service ranges end before 11.5(1)
  cisco:webex_meetings_server ranges end before 3.0
  Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message p...
```

<sub>exit 0, 0.7 s</sub>

```console
$ vulnlookup product "apache httpd 2.4.49" --format brief --sort epss --limit 6
CVE-2021-41773  9.8 CRIT  EPSS 0.999  KEV+ransomware  EXACT
CVE-2021-42013  9.8 CRIT  EPSS 0.999  KEV+ransomware  EXACT
CVE-2021-44790  9.8 CRIT  EPSS 0.965  RANGE  fix 2.4.52
CVE-2021-44224  8.2 HIGH  EPSS 0.822  RANGE  fix 2.4.52
CVE-2024-38475  9.1 CRIT  EPSS 0.779  KEV  RANGE  fix 2.4.60
CVE-2024-27316  7.5 HIGH  EPSS 0.251  RANGE  fix 2.4.59

Not counted (shown with --include-unverified): COND 3
```

<sub>exit 0, 3.3 s</sub>

```console
$ vulnlookup product "openssl 1.1.1u" --format brief --sort epss --limit 5
CVE-2024-5535  9.1 CRIT  EPSS 0.080  RANGE  fix 1.1.1za
CVE-2024-9143  8.8 HIGH  EPSS 0.074  RANGE  fix 1.1.1zb
CVE-2024-2511  5.9 MEDI  EPSS 0.065  RANGE
CVE-2024-4741  9.8 CRIT  EPSS 0.046  RANGE  fix 1.1.1y
CVE-2023-3817  5.3 MEDI  EPSS 0.043  EXACT

Not counted (shown with --include-unverified): PLATFORM 1
```

<sub>exit 0, 3.5 s</sub>

```console
$ vulnlookup product "log4j 2.99" --format brief
log4j 2.99 -> a:apache:log4j (via alias); version NOT in the NVD dictionary (typed as given; only range criteria can match it): no matching CVEs.
```

<sub>exit 4, 23.8 s</sub>

```console
$ vulnlookup resolve moveit
{
  "candidates": [
    {
      "confidence": 1.0,
      "cpe": "a:ipswitch:moveit",
      "deprecated": false,
      "entries": 1,
      "reason": "product name is exactly what you typed",
      "title": "Ipswitch MOVEit"
    },
    {
      "confidence": 1.0,
      "cpe": "a:progress:moveit",
      "deprecated": false,
      "entries": 1,
      "reason": "product name is exactly what you typed",
      "title": "Progress Moveit"
    },
    {
      "confidence": 0.64,
      "cpe": "a:progress:moveit_transfer",
      "deprecated": false,
      "entries": 117,
      "reason": "your words are part of a longer product name",
      "title": "Progress MOVEit Transfer"
    },
    {
      "confidence": 0.63,
      "cpe": "a:progress:moveit_automation",
      "deprecated": false,
      "entries": 35,
      "reason": "your words are part of a longer product name",
      "title": "Progress MOVEit Automation"
    },
    {
      "confidence": 0.62,
      "cpe": "a:ipswitch:moveit_transfer",
      "deprecated": false,
      "entries": 9,
      "reason": "your words are part of a longer product name",
      "title": "Ipswitch MOVEit Transfer"
    },
    {
      "confidence": 0.62,
      "cpe": "a:progress:moveit_cloud",
      "deprecated": false,
      "entries": 6,
      "reason": "your words are part of a longer product name",
      "title": "Progress MOVEit Cloud"
    },
    {
      "confidence": 0.61,
      "cpe": "a:progress:moveit_web_application_firewall",
      "deprecated": false,
      "entries": 5,
      "reason": "your words are part of a longer product name",
      "title": "Progress MOVEit Web Application Firewall (WAF)"
    },
    {
      "confidence": 0.61,
      "cpe": "a:ipswitch:moveit_dmz",
      "deprecated": false,
      "entries": 3,
      "reason": "your words are part of a longer product name",
      "title": "Ipswitch MOVEit DMZ"
    }
  ],
  "pairs": [],
  "query": {
    "text": "moveit",
    "update": "*",
    "version": "*"
  },
  "status": "ambiguous",
  "via": "dictionary"
}
ambiguous: 'moveit' matches 8 products in the NVD dictionary. Pick one with --pick part:vendor:product, or ask which was meant:
  1.00  a:ipswitch:moveit                                Ipswitch MOVEit                          product name is exactly what you typed
  1.00  a:progress:moveit                                Progress Moveit                          product name is exactly what you typed
  0.64  a:progress:moveit_transfer                       Progress MOVEit Transfer                 your words are part of a longer product name
  0.63  a:progress:moveit_automation                     Progress MOVEit Automation               your words are part of a longer product name
  0.62  a:ipswitch:moveit_transfer                       Ipswitch MOVEit Transfer                 your words are part of a longer product name
  0.62  a:progress:moveit_cloud                          Progress MOVEit Cloud                    your words are part of a longer product name
  0.61  a:progress:moveit_web_application_firewall       Progress MOVEit Web Application Firewall your words are part of a longer product name
  0.61  a:ipswitch:moveit_dmz                            Ipswitch MOVEit DMZ                      your words are part of a longer product name
```

<sub>exit 3, 1.4 s</sub>

```console
$ vulnlookup product "apache httpd 2.4.49" --kev --recommend --style executive --format brief --scan0
Subject: apache httpd 2.4.49 -> a:apache:http_server (via alias); version in the NVD dictionary
3 CVE(s) confirmed against the subject: 3 critical, 0 high; 3 in CISA KEV; 3 with EPSS >= 0.1; 3 with exploit evidence (public PoC or in the wild).
Act first:
  - CVE-2021-41773 (9.8 CRIT, EPSS 0.999, KEV)
  - CVE-2021-42013 (9.8 CRIT, EPSS 0.999, KEV)
  - CVE-2024-38475 (9.1 CRIT, EPSS 0.779, KEV): upgrade to 2.4.60

Not counted (shown with --include-unverified): COND 3

open in SCAN 0.0: https://scan0.offensiveadhd.com/?cpe=cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*&kev=1
```

<sub>exit 0, 1.2 s</sub>
