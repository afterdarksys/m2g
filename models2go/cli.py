"""models2go CLI"""
import sys
import json
import click
from typing import Optional
from pathlib import Path

from .client import Models2GoClient

CONFIG_PATH = Path.home() / ".models2go" / "config.json"


def load_config() -> dict:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception:
            return {}
    return {"current_profile": "default", "profiles": {"default": {}}}


def save_config(api_key: Optional[str] = None, url: Optional[str] = None, profile: Optional[str] = None) -> dict:
    config = load_config()
    if "profiles" not in config:
        config["profiles"] = {}
    if "current_profile" not in config:
        config["current_profile"] = "default"
    if profile:
        config["current_profile"] = profile
    current = config["current_profile"]
    config["profiles"].setdefault(current, {})
    if api_key is not None:
        config["profiles"][current]["api_key"] = api_key
    if url is not None:
        config["profiles"][current]["url"] = url
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(config, indent=2))
    return config


def get_client(api_key: Optional[str] = None, url: Optional[str] = None) -> Models2GoClient:
    return Models2GoClient(api_key=api_key, base_url=url)


def output_result(result: dict, format: str = "text"):
    """Output result in specified format"""
    if format == "json":
        click.echo(json.dumps(result, indent=2))
        return

    # Text format - pretty print key results
    if "prediction" in result:
        pred = result["prediction"]
        conf = result.get("confidence", 0)
        color = "red" if pred in ["phishing", "malicious", "dga", "attack", "ckd"] else "green"
        click.secho(f"Result: {pred.upper()}", fg=color, bold=True)
        click.echo(f"Confidence: {conf:.1%}")
        if "probabilities" in result:
            click.echo("Probabilities:")
            for k, v in result["probabilities"].items():
                click.echo(f"  {k}: {v:.1%}")
    elif "is_malicious" in result:
        is_mal = result["is_malicious"]
        color = "red" if is_mal else "green"
        status = "MALICIOUS" if is_mal else "CLEAN"
        click.secho(f"Result: {status}", fg=color, bold=True)
        if result.get("malware_family"):
            click.echo(f"Family: {result['malware_family']}")
    elif "threat_score" in result:
        score = result["threat_score"]
        color = "red" if score > 0.5 else "yellow" if score > 0.2 else "green"
        click.secho(f"Threat Score: {score:.2f}", fg=color, bold=True)
        if result.get("risk_level"):
            click.echo(f"Risk Level: {result['risk_level']}")
    else:
        click.echo(json.dumps(result, indent=2))

    if "latency_ms" in result:
        click.echo(f"Latency: {result['latency_ms']:.0f}ms")


@click.group()
@click.option("--api-key", envvar="MODELS2GO_API_KEY", help="API key")
@click.option("--url", envvar="MODELS2GO_URL", help="API URL")
@click.option("--json", "output_json", is_flag=True, help="Output as JSON")
@click.version_option()
@click.pass_context
def cli(ctx, api_key, url, output_json):
    """models2go - ML Security Models as a Service

    Scan URLs, emails, and files for threats using ML models.

    \b
    Examples:
      m2g scan url https://suspicious-site.com
      m2g scan email -f email.txt
      m2g lookup 8.8.8.8
      m2g hash abc123def456...
    """
    ctx.ensure_object(dict)
    config = load_config()
    current = config.get("current_profile", "default")
    profile_cfg = config.get("profiles", {}).get(current, {})
    ctx.obj["api_key"] = api_key or profile_cfg.get("api_key")
    ctx.obj["url"] = url or profile_cfg.get("url")
    ctx.obj["format"] = "json" if output_json else "text"


@cli.command("config")
@click.option("--api-key", help="Set default API key")
@click.option("--url", help="Set default API URL")
@click.option("--profile", help="Profile name (e.g., dev, prod)")
def config_cmd(api_key, url, profile):
    """Show or update CLI config"""
    if api_key is None and url is None and profile is None:
        click.echo(json.dumps(load_config(), indent=2))
        return
    updated = save_config(api_key=api_key, url=url, profile=profile)
    click.echo(json.dumps(updated, indent=2))


@cli.command("use")
@click.argument("profile")
def use_profile(profile):
    """Switch active profile"""
    updated = save_config(profile=profile)
    click.echo(json.dumps(updated, indent=2))


@cli.group()
def scan():
    """Scan URLs or emails for phishing"""
    pass


@scan.command("url")
@click.argument("url")
@click.pass_context
def scan_url(ctx, url):
    """Scan a URL for phishing indicators

    \b
    Example:
      m2g scan url https://suspicious-login.com/verify
    """
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.scan_url(url)
        output_result(result, ctx.obj["format"])
        if result.get("prediction") == "phishing":
            sys.exit(1)


@scan.command("email")
@click.option("-s", "--subject", default="", help="Email subject")
@click.option("-b", "--body", help="Email body text")
@click.option("-f", "--file", "file_path", type=click.Path(exists=True), help="Read email from file")
@click.pass_context
def scan_email(ctx, subject, body, file_path):
    """Scan an email for phishing indicators

    \b
    Examples:
      m2g scan email -b "Click here to verify your account"
      m2g scan email -f suspicious_email.txt
    """
    if file_path:
        with open(file_path) as f:
            body = f.read()
    if not body:
        click.echo("Error: Provide email body with -b or -f", err=True)
        sys.exit(1)

    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.scan_email(body, subject)
        output_result(result, ctx.obj["format"])
        if result.get("prediction") == "phishing":
            sys.exit(1)


@cli.command("lookup")
@click.argument("indicator")
@click.option("-t", "--type", "indicator_type", help="Type: ip, domain, url, hash")
@click.pass_context
def lookup(ctx, indicator, indicator_type):
    """Look up any threat indicator (IP, domain, URL, hash)

    Auto-detects indicator type if not specified.

    \b
    Examples:
      m2g lookup 8.8.8.8
      m2g lookup evil-domain.com
      m2g lookup https://phishing-site.com
      m2g lookup abc123def456789...
    """
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.lookup(indicator, indicator_type)
        output_result(result, ctx.obj["format"])


@cli.command("hash")
@click.argument("file_hash")
@click.pass_context
def check_hash(ctx, file_hash):
    """Look up file hash in malware database

    Supports MD5, SHA1, and SHA256 hashes.

    \b
    Example:
      m2g hash 44d88612fea8a8f36de82e1278abb02f
    """
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.lookup_hash(file_hash)
        output_result(result, ctx.obj["format"])
        if result.get("is_malicious"):
            sys.exit(1)


@cli.command("ip")
@click.argument("ip_address")
@click.pass_context
def check_ip(ctx, ip_address):
    """Look up IP address reputation

    \b
    Example:
      m2g ip 192.168.1.1
    """
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.lookup_ip(ip_address)
        output_result(result, ctx.obj["format"])


@cli.command("dga")
@click.argument("domain")
@click.pass_context
def check_dga(ctx, domain):
    """Check if domain is algorithmically generated (DGA)

    \b
    Example:
      m2g dga asdfjkl123xyz.com
    """
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.check_dga(domain)
        output_result(result, ctx.obj["format"])
        if result.get("prediction") == "dga":
            sys.exit(1)


@cli.command("models")
@click.pass_context
def list_models(ctx):
    """List available ML models"""
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.models()
        if ctx.obj["format"] == "json":
            click.echo(json.dumps(result, indent=2))
        else:
            for model in result:
                status = click.style("LOADED", fg="green") if model["loaded"] else click.style("NOT LOADED", fg="red")
                click.echo(f"{model['name']} [{status}]")
                click.echo(f"  Endpoint: {model['endpoint']}")
                click.echo(f"  Type: {model['type']}")
                click.echo()


@cli.command("health")
@click.pass_context
def health(ctx):
    """Check API health status"""
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.health()
        if ctx.obj["format"] == "json":
            click.echo(json.dumps(result, indent=2))
        else:
            status = result.get("status", "unknown")
            color = "green" if status == "healthy" else "red"
            click.secho(f"Status: {status.upper()}", fg=color, bold=True)
            click.echo(f"Models loaded: {result.get('models_loaded', 0)}")
            click.echo(f"Uptime: {result.get('uptime_seconds', 0):.0f}s")


# ===== API key management (admin) =====
@cli.group()
def keys():
    """Manage API keys (admin only)"""
    pass


@keys.command("list")
@click.option("--user-id", help="Filter by user ID")
@click.pass_context
def keys_list(ctx, user_id):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.list_api_keys(user_id=user_id)
        output_result(result, ctx.obj["format"])


@keys.command("create")
@click.option("--name", required=True, help="Key name")
@click.option("--tier", default="free", help="Tier (free, student, indie, professional, education, government, enterprise)")
@click.option("--user-id", help="User ID to associate")
@click.option("--expires-days", type=int, help="Expire after N days")
@click.pass_context
def keys_create(ctx, name, tier, user_id, expires_days):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.create_api_key(name=name, tier=tier, user_id=user_id, expires_days=expires_days)
        output_result(result, ctx.obj["format"])


@keys.command("get")
@click.argument("key_prefix")
@click.pass_context
def keys_get(ctx, key_prefix):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.get_api_key(key_prefix)
        output_result(result, ctx.obj["format"])


@keys.command("revoke")
@click.argument("key_prefix")
@click.pass_context
def keys_revoke(ctx, key_prefix):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.revoke_api_key(key_prefix)
        output_result(result, ctx.obj["format"])


@keys.command("delete")
@click.argument("key_prefix")
@click.pass_context
def keys_delete(ctx, key_prefix):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.delete_api_key(key_prefix)
        output_result(result, ctx.obj["format"])


@keys.command("usage")
@click.argument("key_prefix")
@click.option("--days", default=30, help="Days to include")
@click.pass_context
def keys_usage(ctx, key_prefix, days):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.api_key_usage(key_prefix, days=days)
        output_result(result, ctx.obj["format"])


@keys.command("rotate")
@click.argument("key_prefix")
@click.pass_context
def keys_rotate(ctx, key_prefix):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.rotate_api_key(key_prefix)
        output_result(result, ctx.obj["format"])


@keys.command("permissions")
@click.argument("key_prefix")
@click.option("--allowlist", multiple=True, help="Allowed path prefixes (repeatable)")
@click.pass_context
def keys_permissions(ctx, key_prefix, allowlist):
    permissions = {"allowlist": list(allowlist)}
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.update_api_key_permissions(key_prefix, permissions)
        output_result(result, ctx.obj["format"])


@keys.command("admin-regenerate")
@click.pass_context
def keys_admin_regenerate(ctx):
    with get_client(ctx.obj["api_key"], ctx.obj["url"]) as client:
        result = client.regenerate_admin_key()
        output_result(result, ctx.obj["format"])


def main():
    cli(obj={})


if __name__ == "__main__":
    main()
