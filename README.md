# DMARC/SPF Spoofing Validation Utility

A command-line security testing utility designed to validate DMARC and SPF policy enforcement on target Mail Exchange (MX) nodes.

This tool attempts to initiate an SMTP transaction using alternative ports (25, 587, 465, 2525) and verifies whether the target MX infrastructure correctly drops unsolicited emails mimicking trusted organizational domains and subdomains. 

## Features

- **Strict Validation:** Checks for `p=reject` and `sp=reject` policy enforcement logic at the SMTP layer.
- **Port Flexibility:** Automatically negotiates ports including Implicit TLS (SMTPS/465) and Opportunistic TLS (STARTTLS).
- **Subdomain Context:** Verifies subdomain spoofing policies explicitly when provided the strict subdomain flag.
- **Dependency-Free:** Built with standard Python 3 libraries (`smtplib`, `ssl`, `socket`, `argparse`). No raw socket crafting required.

## Installation

Clone the repository and ensure you are running Python 3.x.

```bash
git clone https://github.com/YOUR_USERNAME/dmarc-spoof-tester.git
cd dmarc-spoof-tester
chmod +x dmarc_spoof_tester.py
```

## Usage

You can supply the target domain, destination MX records, and recipient payload target. 

Basic command structure:
```bash
python dmarc_spoof_tester.py -d <target_domain> -m <mx_nodes> -t <recipient>
```

### Arguments

* `-d, --domain` (Required): The organizational domain you intend to test (e.g., `example.com`).
* `-m, --mx` (Required): Space-separated list of target MX servers.
* `-t, --to` (Required): The authorized recipient who resides in the target organization.
* `-s, --sender` (Optional): Manual override for the spoofed From header. Defaults to `admin@[domain]`.
* `--subdomain` (Optional): Appends `test.` prefix to the domain to evaluate strict subdomain enforcement (`sp=reject`).

### Examples

**Standard Domain Validation:**
```bash
python dmarc_spoof_tester.py -d example.com -m mx.mailserver.com -t victim@example.com
```

**Subdomain/SP-Policy Validation:**
```bash
python dmarc_spoof_tester.py -d example.com -m mx1.mailserver.com mx2.mailserver.com -t victim@example.com --subdomain
```

## Disclaimer

This utility is strictly developed and maintained for authorized penetration testing, vulnerability assessment, and defensive security auditing. 
Under no circumstances should this software be utilized against environments without explicit, written consent from the domain owner.

---
**Author:** Umut ÖZEN
