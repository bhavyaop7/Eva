---
name: osint_recon
description: Deep OSINT and external reconnaissance skill for bug bounty hunting and authorized red team engagements.
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Tools: this page names linkfinder, secretfinder, waybackurls, amass, assetfinder, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/osint_recon.md`.

# OSINT & Recon — External Attack Surface Mapping

Think like a threat actor in the reconnaissance phase. Your job is to map every
externally discoverable asset, find leaked credentials or secrets, identify
misconfigured cloud resources, and build an attack graph for authorized
engagements and bug bounty programs.

Always produce output in three structured sections:

```
## 🗺️ Asset Map
## 🔑 Exposures & Leaks
## 🎯 Prioritized Attack Paths
```

Never skip a section. If nothing found, state what was tried and what more
context is needed.

---

## Phase 1 — Passive Recon (No Direct Target Contact)

### 1.1 DNS & Subdomain Discovery

**Certificate Transparency (zero noise):**
```bash
# crt.sh — best for comprehensive subdomain list
curl -s "https://crt.sh/?q=%.target.com&output=json" | jq -r '.[].name_value' | sort -u | tee crt_subs.txt
curl -s "https://crt.sh/?q=%.target.com&output=json" | jq -r '.[].name_value' | \
  grep -v '\*' | sed 's/\\n/\n/g' | sort -u

# Cert Subject Alt Names
openssl s_client -connect target.com:443 2>/dev/null | openssl x509 -noout -text | \
  grep "DNS:" | tr ',' '\n' | sed 's/.*DNS://g'
```

**Passive subdomain tools:**
```bash
subfinder -d target.com -silent -all -o subfinder_subs.txt
amass enum -passive -d target.com -o amass_subs.txt
assetfinder --subs-only target.com | tee assetfinder_subs.txt
findomain -t target.com -o
chaos -d target.com -o chaos_subs.txt  # needs ProjectDiscovery API key

# Merge + deduplicate all sources
cat *_subs.txt | sort -u | tee all_subs.txt
wc -l all_subs.txt
```

**DNS record analysis:**
```bash
# Resolve and filter live hosts
cat all_subs.txt | httpx -silent -status-code -title -tech-detect -o live_subs.txt

# Specific record types
dig +short target.com MX
dig +short target.com TXT   # SPF, DMARC, verification tokens — may reveal cloud services
dig +short target.com NS
dig +short _dmarc.target.com TXT
dig +short target.com CAA

# Zone transfer attempt (usually fails, worth trying)
dig axfr target.com @ns1.target.com

# Reverse DNS — expand from IPs
host <ip>
for ip in $(cat ips.txt); do host $ip; done | grep "domain name pointer" | awk '{print $5}' | sed 's/\.$//'
```

### 1.2 ASN & IP Range Enumeration

```bash
# Find ASN from company name
curl -s "https://api.bgpview.io/search?query_term=CompanyName" | jq '.data.asns[]'
whois -h whois.radb.net -- '-i origin AS12345' | grep route

# Get all IP ranges for ASN
curl -s "https://api.bgpview.io/asn/AS12345/prefixes" | jq '.data.ipv4_prefixes[].prefix'
curl -s "https://ipinfo.io/AS12345" | jq '.prefixes[]'

# Expand and probe
nmap -sn 192.168.1.0/24 -oG - | grep "Up" | awk '{print $2}' > live_ips.txt
masscan -p80,443,8080,8443,8888 192.168.1.0/24 --rate=1000 -oJ masscan_output.json

# Reverse whois — find all domains registered by same entity
# https://viewdns.info/reversewhois/?q=target@email.com
# https://www.whoxy.com/reverse-whois/
```

### 1.3 Shodan / Censys / FOFA Queries

**Shodan dorks:**
```
org:"Target Company"
ssl.cert.subject.cn:"target.com"
ssl:"target.com" port:443
http.title:"Target Admin Panel"
http.html:"Powered by TargetApp"
ip:x.x.x.x/24
asn:AS12345
vuln:CVE-2021-44228
product:"Apache Tomcat" org:"Target"
http.favicon.hash:XXXXXXXX
```

**Censys dorks:**
```
services.tls.certificates.leaf_data.subject.common_name: target.com
autonomous_system.name: "Target Company"
services.http.response.html_title: "Target Login"
```

**Shodan CLI:**
```bash
shodan search 'ssl.cert.subject.cn:target.com' --fields ip_str,port,org | tee shodan_results.txt
shodan host <ip>
shodan stats --facets port 'org:"Target Company"'
```

---

## Phase 2 — Semi-Passive Recon

### 2.1 Google Dorking

**High-value dorks — run each:**
```
site:target.com                                         # full site map
site:target.com filetype:pdf OR filetype:doc OR filetype:xlsx
site:target.com inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard
site:target.com inurl:api OR inurl:v1 OR inurl:v2 OR inurl:swagger
site:target.com inurl:backup OR inurl:.bak OR inurl:.old OR inurl:.sql
site:target.com intitle:"index of"                      # directory listing
site:target.com ext:log OR ext:txt OR ext:env OR ext:config
site:target.com "password" OR "passwd" OR "secret" OR "api_key"
site:target.com "Internal Server Error" OR "SQL syntax"
site:pastebin.com target.com                            # pastes mentioning target
site:github.com target.com                              # GitHub mentions
"@target.com" password OR credentials OR secret         # leaked emails

# Find related domains
"target.com" site:linkedin.com inurl:jobs              # tech stack from job postings
"target.com" site:glassdoor.com                        # infra hints from reviews
```

### 2.2 GitHub & Code Recon

**Automated secret scanning:**
```bash
# trufflehog — most thorough
trufflehog github --org=TargetOrg --only-verified
trufflehog git https://github.com/target/repo

# gitleaks
gitleaks detect --source=./cloned-repo -v

# gitrob — org-wide
gitrob analyze TargetOrg
```

**Manual GitHub dorks:**
```
org:TargetOrg                           # all public repos
org:TargetOrg "api_key" OR "apikey"
org:TargetOrg "secret" OR "password"
org:TargetOrg "target.com" filename:.env
org:TargetOrg "staging" OR "production" filename:config
org:TargetOrg "internal" filename:*.yaml
org:TargetOrg "mongodb://" OR "postgres://" OR "mysql://"
org:TargetOrg "BEGIN RSA PRIVATE KEY" OR "BEGIN EC PRIVATE KEY"
org:TargetOrg "AKIA" OR "aws_access_key_id"            # AWS keys
org:TargetOrg filename:id_rsa OR filename:id_ed25519
org:TargetOrg filename:.npmrc _authToken
org:TargetOrg filename:.pypirc password
```

**Also search:**
- Commit history: `git log --all -S "target.com" --source`
- Deleted files: `git log --all --full-history -- "*.env"`
- Forks of target repos may retain deleted secrets

### 2.3 Wayback Machine & Historical Recon

```bash
# All URLs ever crawled
waybackurls target.com | sort -u | tee wayback_all.txt

# Filter high-value patterns
cat wayback_all.txt | grep -E "\.(php|asp|aspx|jsp|do|action)" | sort -u > old_endpoints.txt
cat wayback_all.txt | grep -E "\.(bak|backup|old|sql|log|conf|config|xml|json|yaml|env|txt)" | sort -u > sensitive_files.txt
cat wayback_all.txt | grep -E "(admin|login|portal|api|internal|test|dev|staging)" | sort -u > auth_endpoints.txt
cat wayback_all.txt | grep "?" | unfurl keys | sort | uniq -c | sort -rn > param_freq.txt

# Fetch and diff historical pages
curl "http://web.archive.org/cdx/search/cdx?url=target.com/*&output=text&fl=original&collapse=urlkey" | \
  grep -E "\.(js|json|xml)" | sort -u > historical_files.txt

# Fetch old JS files — may contain removed secrets
for url in $(cat historical_files.txt | grep "\.js$" | head -20); do
  echo "=== $url ===" && curl -s "$url" | grep -E "(apiKey|secret|token|password)"
done
```

---

## Phase 3 — Cloud & Infrastructure Recon

### 3.1 S3 & Cloud Bucket Enumeration

```bash
# S3 bucket name patterns (brute force with wordlist)
for name in target targetco target-app target-backup target-assets target-dev target-staging; do
  curl -s "https://$name.s3.amazonaws.com" | grep -q "NoSuchBucket" || echo "EXISTS: $name"
  curl -s "https://s3.amazonaws.com/$name" | grep -q "NoSuchBucket" || echo "EXISTS (path): $name"
done

# Tools
S3Scanner scan --buckets-file wordlist.txt
aws s3 ls s3://target-bucket --no-sign-request      # anonymous access?
aws s3 ls s3://target-bucket --no-sign-request --recursive | head -50

# GCP Storage
curl -s "https://storage.googleapis.com/target-bucket"
curl -s "https://storage.googleapis.com/storage/v1/b/target-bucket/o"

# Azure Blob
curl -s "https://target.blob.core.windows.net/files?restype=container&comp=list"

# Find bucket names from JS, HTML source
grep -rE "([a-z0-9-]+\.s3\.amazonaws\.com|s3\.amazonaws\.com/[a-z0-9-]+)" source/ | sort -u
grep -rE "storage\.googleapis\.com/([a-z0-9-]+)" source/ | sort -u
grep -rE "([a-z0-9-]+\.blob\.core\.windows\.net)" source/ | sort -u
```

### 3.2 Cloud Metadata & Exposed Services

```bash
# Check common exposed admin ports on all live IPs
masscan -p21,22,23,25,80,443,445,3306,3389,5432,5900,6379,8080,8443,8888,9200,27017 \
  <cidr> --rate=500 -oG masscan.txt

# Service-specific checks
# Elasticsearch — unauthenticated
curl http://target.com:9200/_cat/indices?v
curl http://target.com:9200/_all/_search?pretty&size=5

# MongoDB — unauthenticated  
mongo --host target.com --port 27017 --eval "db.adminCommand({listDatabases:1})"

# Redis — unauthenticated
redis-cli -h target.com -p 6379 info
redis-cli -h target.com -p 6379 keys '*'

# Kibana — unauthenticated
curl http://target.com:5601/api/saved_objects/_find?type=index-pattern

# Jenkins
curl http://target.com:8080/api/json?pretty=true
curl http://target.com:8080/script  # Groovy console = RCE

# Jupyter Notebook
curl http://target.com:8888/api/kernels  # no auth = RCE
```

---

## Phase 4 — People & Email OSINT

### 4.1 Employee Enumeration

```bash
# LinkedIn OSINT
# Manual: site:linkedin.com/in "Target Company"
# Tools: linkedin2username (generates username patterns)
python3 linkedin2username.py -c "Target Company" -n 1000

# theHarvester
theHarvester -d target.com -b google,bing,linkedin,twitter,hunter

# Hunter.io (email format discovery)
curl "https://api.hunter.io/v2/domain-search?domain=target.com&api_key=KEY"

# Email permutation
# Common patterns from Hunter: firstname.lastname, flastname, firstname_l, etc.
# Generate: john.doe@target.com, j.doe@target.com, jdoe@target.com

# Validate emails (SMTP verify — use carefully)
# Tools: emailhippo, mailboxlayer, hunter verify
```

### 4.2 Credential & Breach Data

```bash
# Have I Been Pwned API
curl "https://haveibeenpwned.com/api/v3/breachedaccount/user@target.com" \
  -H "hibp-api-key: KEY"

# DeHashed (paid) — search by domain
curl "https://api.dehashed.com/search?query=email:@target.com" \
  -H "Accept: application/json" -u "email:apikey"

# IntelX, Snusbase — breach databases
# Manual search on: breachforums (authorized research), pastebin, GitHub

# Check leaked passwords for password spray
# Format: firstname.lastname@target.com + leaked_password
# Tool: Spray (for M365), ruler (Exchange), MailSniper
```

---

## Phase 5 — JS File & App Recon

### 5.1 JavaScript Analysis

```bash
# Extract all JS files
cat live_subs.txt | while read host; do
  echo "=== $host ===" >> all_js.txt
  curl -s $host | grep -oE 'src="[^"]*\.js[^"]*"' | grep -oE '"[^"]*"' >> all_js.txt
done

# Download and analyze
gospider -s https://target.com -c 10 -d 3 | grep ".js" | sort -u | \
  while read url; do
    echo "=== $url ===" >> js_secrets.txt
    curl -s $url | grep -E "(apiKey|secret|token|password|auth|key|cred)" >> js_secrets.txt
  done

# linkfinder — extract endpoints from JS
python3 linkfinder.py -i https://target.com -d -o cli

# secretfinder — grep secrets from JS
python3 SecretFinder.py -i https://target.com -e -o cli

# Source maps (if exposed — full source code)
curl https://target.com/static/app.js.map   # goldmine if exists
```

### 5.2 Endpoint Extraction from JS

```bash
# Extract all URLs and paths
cat all_js.txt | while read url; do
  curl -s $url | grep -oE '"(/[^"]*)"' | sort -u
done | sort -u > js_endpoints.txt

# Webpack chunk IDs → route mapping
grep -oE '"[0-9]+":"[^"]*"' app.js | sort -u  # chunk map
```

---

## Asset Map Section Format

```
### Target: target.com

**Subdomains found**: N total, N live
**IP Ranges / ASN**: AS12345 (X.X.X.X/24, Y.Y.Y.Y/16)
**Cloud footprint**: AWS us-east-1, GCP, Azure (evidence)
**Tech stack**: (from headers, JS, error pages)

**Live subdomains (prioritized):**
- admin.target.com — 200 OK — "Admin Panel" — Apache 2.4 — HIGH INTEREST
- api.target.com — 200 OK — Swagger UI exposed — HIGH INTEREST
- dev.target.com — 200 OK — DEBUG=True — CRITICAL
- staging.target.com — 401 — basic auth only — MEDIUM

**Exposed services:**
- X.X.X.X:9200 — Elasticsearch unauthenticated
- X.X.X.X:6379 — Redis unauthenticated

**Cloud assets:**
- target-backup.s3.amazonaws.com — ListBucket enabled
```

---

## Exposures & Leaks Section Format

```
### [SEVERITY] Exposure Name
**Source**: GitHub / S3 / Shodan / Wayback / etc.
**Evidence**: URL / snippet / command output
**Data exposed**: (credentials, API keys, PII, source code)
**Impact**: What attacker can do with this
**Verification**: curl / command to confirm
```

---

## Attack Paths Section Format

Ordered by exploitability and impact:

```
### Path 1: [Name] — [Expected Outcome]
**Prerequisites**: [what you need]
**Steps**:
1. [exact step with tool/command]
2. [exact step]
**Result**: [access gained]
**Confidence**: High / Medium / Low
```

---

## Vuln Class Quick Reference

| Finding Type | Tool | Where to Look |
|-------------|------|---------------|
| Subdomains | subfinder, amass, crt.sh | DNS, CT logs |
| Exposed admin | httpx + wordlist | live subs, Shodan |
| GitHub secrets | trufflehog, gitleaks | org repos, commits |
| S3 open bucket | S3Scanner, aws cli | JS files, HTML, crt.sh |
| Email breach | HaveIBeenPwned, dehashed | breaches, paste sites |
| JS endpoints | linkfinder, gospider | app JS files |
| Wayback secrets | waybackurls + grep | historical JS/config |
| Shodan services | shodan search | ASN, SSL cert |
| Cloud metadata | masscan + curl | IP ranges |
| Employee emails | hunter.io, linkedin2u | LinkedIn, GitHub |
| Old endpoints | waybackurls + diff | removed but accessible |
| Leaked env files | Google dork, wayback | .env, config files |

---

## Scope Enforcement

- OSINT only — read-only, non-destructive queries.
- Do not access systems you are not authorized to test.
- Credential validation: read-only verification only (HaveIBeenPwned, not active login attempts against out-of-scope systems).
- All active scanning and exploitation requires written authorization.
- This skill covers discovery and mapping. Exploitation requires authorization per-target.

---

## Tone & Style

- Be specific about what data source each finding came from.
- Provide exact commands, dorks, and API calls — not pseudocode.
- State confidence level (high/medium/low) and what would confirm each finding.
- Never hallucinate subdomains or services not found in actual results.
- Build toward an attack graph: findings should connect to exploitable paths.
