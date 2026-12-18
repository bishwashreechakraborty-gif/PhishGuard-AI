# PHISHGUARD AI – Feature Dictionary

> **Schema Version:** `1.0.0` (`FEATURE_SCHEMA_V1`, Part 1 implemented in `app/ml/feature_extractor.py`)
> **Parity Rule:** Every feature defined here is computed identically during offline dataset processing and Flask inference without visiting submitted URLs.
> **Stability Rule:** Never rename, remove, or reorder features in `FEATURE_SCHEMA_V1` without bumping the schema version and updating/retraining the complete ML pipeline.

## Implemented Feature Groups (`v1.0.0` – 15 Features)

- **Structural & Length Counts:** `url_length`, `domain_length`, `num_subdomains`, `num_query_params`, `path_length`
- **Character Counts:** `num_dots`, `num_hyphens`, `num_underscores`, `num_digits`, `num_special_chars`, `num_slashes`
- **Binary Structural / Protocol Indicators:** `has_ip_address`, `has_at_symbol`, `has_https`, `has_suspicious_port`

## Planned Future Feature Groups (`TODO` – Next Part)

- `TODO`: Information-theoretic entropy (URL entropy, domain entropy)
- `TODO`: Lexical phishing indicators (Punycode, suspicious TLDs, URL encoding counts, redirect parameters, shorteners, suspicious keywords, brand similarity)

## Feature Specification Table (`v1.0.0`)

| # | Feature Name | Group | Data Type | Definition | Extraction Procedure | Interpretation | Known Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `url_length` | Length | `int` | Total character length of trimmed URL | `len(cleaned_url)` | Very long URLs often hide obfuscated paths or redirect parameters. | Legitimate tracking/SSO URLs can also be long. |
| 2 | `domain_length` | Length | `int` | Length of extracted hostname/IP string | `len(parsed.hostname or "")` | Unusually long domains may indicate subdomain stuffing or DGA-like hosts. | Legitimate CDN or cloud service domains can be lengthy. |
| 3 | `num_dots` | Character Count | `int` | Count of `.` characters across the URL | `cleaned_url.count(".")` | Many dots often reflect deep deceptive subdomains or dotted paths. | Multi-part TLDs and versioned filenames also contain dots. |
| 4 | `num_hyphens` | Character Count | `int` | Count of `-` characters across the URL | `cleaned_url.count("-")` | Phishers frequently hyphenate brand lookalikes (e.g., `secure-login-bank`). | Legitimate SEO slugs and CDN hosts also use hyphens. |
| 5 | `num_underscores` | Character Count | `int` | Count of `_` characters across the URL | `cleaned_url.count("_")` | Underscores are invalid in standard DNS hostnames and often appear in crafted paths/queries. | Common in legitimate query parameter names (`utm_source`). |
| 6 | `num_digits` | Character Count | `int` | Count of ASCII digits (`0`–`9`) across the URL | `sum(ch.isascii() and ch.isdigit())` | High digit counts can indicate IP literals, random tokens, or generated subdomains. | Legitimate session IDs, dates, and numeric IDs contain digits. |
| 7 | `num_special_chars` | Character Count | `int` | Count of non-alphanumeric chars excluding `.`, `-`, `_`, `/` | Count `not ch.isalnum() and ch not in {'.','-','_','/'}` | Captures symbols like `:`, `?`, `&`, `=`, `@`, `%`, `#` while avoiding double-counting dots/hyphens/underscores/slashes. | Query-heavy legitimate URLs naturally score higher. |
| 8 | `num_subdomains` | Structure | `int` | Number of subdomain labels beyond base domain + TLD | `0` for IPs/`localhost`/<=2 labels; else `len(labels) - 2` | Excessive subdomains (e.g., `paypal.login.verify.example.com`) mimic trusted brands. | Without a Public Suffix List, multi-part TLDs like `.co.uk` add +1 to the count. |
| 9 | `num_slashes` | Character Count | `int` | Count of `/` characters across the URL | `cleaned_url.count("/")` | Deep path nesting or `//` redirects increase slash counts. | Content-rich legitimate sites also have nested paths. |
| 10 | `num_query_params` | Structure | `int` | Number of parsed query key-value pairs | `len(parse_qsl(parsed.query, keep_blank_values=True))` | Many parameters can indicate open redirects or credential-passing payloads. | Legitimate analytics/search URLs often have multiple parameters. |
| 11 | `has_ip_address` | Indicator | `int` (`0`/`1`) | Whether hostname is an IPv4 or IPv6 literal | `1` if `ipaddress.ip_address(host)` succeeds, else `0` | Consumer websites rarely serve login pages directly over raw IP addresses. | Local admin tools or test servers may legitimately use IPs. |
| 12 | `has_at_symbol` | Indicator | `int` (`0`/`1`) | Whether `@` appears in the URL | `int("@" in cleaned_url)` | Used in authority userinfo (`https://brand.com@evil.com`) to mislead users. | Can rarely appear inside legitimate query strings or email parameters. |
| 13 | `has_https` | Protocol | `int` (`0`/`1`) | Whether URL scheme is `https` | `int(parsed.scheme.lower() == "https")` | Plain `http` lacks transport encryption; still, modern phishing frequently uses free HTTPS certs. | HTTPS alone does not prove legitimacy. |
| 14 | `has_suspicious_port` | Protocol | `int` (`0`/`1`) | Whether an explicit non-standard port (`not in {80, 443}`) or malformed port is present | `1` if port is malformed or explicit port != `80`/`443`, else `0` | Phishing kits occasionally run on non-standard ports (`8080`, `8443`, etc.). | Developer staging environments also use non-standard ports. |
| 15 | `path_length` | Length | `int` | Character length of URL path component | `len(parsed.path)` | Long paths can hide brand keywords or encoded redirect targets. | Legitimate CMS article slugs can also have long paths. |
