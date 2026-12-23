# Sigma Webserver Access-Log Field Mapping

The `category: webserver` Sigma rules in this repository (`sigma/artex-http-*.yml`, `sigma/behavior/artex_http_error_response.yml`, `sigma/behavior/artex_scanner_tool_ua.yml`, `sigma/behavior/artex_api_http_*.yml`, and their correlation rules) author detections against W3C Extended Log File Format field names (`cs-uri-stem`, `sc-status`, `c-useragent`, `c-ip`, `cs-host`).

Because Apache HTTP Server, Nginx, and AWS Application Load Balancer (ALB) access logs use different field names and URI formatting, `sigma/pipelines/` ships three pySigma processing pipelines to normalize these fields during query conversion.

## Field Mapping Matrix

| Canonical Sigma Field | Meaning | Apache (`apache_access.yml`) | Nginx (`nginx_access.yml`) | AWS ALB (`aws_alb.yml`) |
| --- | --- | --- | --- | --- |
| `cs-uri-stem` | Normalized URI path **without** query string | `url_path` (`%U`) | `uri` (`$uri`) | `request_url_path` (derived from `request_url`) |
| `sc-status` | HTTP response status code | `status` (`%>s`) | `status` (`$status`) | `elb_status_code` (or target status if preferred) |
| `c-useragent` | Full `User-Agent` request header | `http_user_agent` (`%{User-Agent}i`) | `http_user_agent` (`$http_user_agent`) | `user_agent` |
| `c-ip` | Client IP address | `clientip` (`%a` or `%h`) | `remote_addr` (`$remote_addr`) | `client_ip` (split from `client:port`) |
| `cs-host` | Target virtual host / `Host` header | `vhost` (`%v` or `%{Host}i`) | `host` (`$host`) | `domain_name` (or host parsed from `request_url`) |

## Ingest Normalization Notes

1. **Strip query strings from `cs-uri-stem` equivalents:**
   - **Apache:** Use `%U` (URL path requested, excluding any query string) rather than `%r` (full request line).
   - **Nginx:** Map `$uri` (normalized current URI without arguments) rather than `$request_uri` (raw URI with `?query`).
   - **AWS ALB:** Raw ALB access logs record `request_url` as `"scheme://host:port/path?query"`. Extract the path component without query parameters into `request_url_path` at ingest time (for example, via Splunk `rex`, OpenSearch ingest Grok/dissect, or Athena `url_extract_path(request_url)`). Keeping query strings attached breaks `value_count` distinct-path correlations (`artex_enum_burst`, `artex_api_401_multi_path_burst`) by treating `?page=1` and `?page=2` as distinct endpoints.
2. **Client IP behind reverse proxies or load balancers (`c-ip`):**
   - When Apache or Nginx sits behind a trusted CDN or load balancer, configure `mod_remoteip` (Apache `%a`) or `ngx_http_realip_module` (Nginx `$remote_addr`) so `clientip` / `remote_addr` records the true originating client IP rather than the upstream proxy address. Never trust client-supplied `X-Forwarded-For` headers from untrusted networks.

## Converting Rules with pySigma

### CLI (`sigma-cli`)

```sh
sigma convert -t splunk -p sigma/pipelines/apache_access.yml sigma/
sigma convert -t splunk -p sigma/pipelines/nginx_access.yml sigma/
sigma convert -t splunk -p sigma/pipelines/aws_alb.yml sigma/
```

### Python (`pySigma`)

```python
from pathlib import Path
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

pipeline = ProcessingPipeline.from_yaml(Path("sigma/pipelines/nginx_access.yml").read_text())
rule_paths = [p for p in sorted(Path("sigma").rglob("*.yml")) if "pipelines" not in p.parts]
collection = SigmaCollection.from_yaml("\n---\n".join(p.read_text() for p in rule_paths))
queries = SplunkBackend(processing_pipeline=pipeline).convert(collection)
```

`tests/test_behavior.py` automatically loads all three pipelines and verifies that `SplunkBackend` rewrites every webserver base and correlation rule cleanly with zero unmapped W3C fields remaining.
