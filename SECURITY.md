# Security Policy — Novin VMS Integration SDK

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes |
| `< 1.0` | Upgrade to `1.x` |

## Commercial Access & Key Provisioning

Novin Technologies Ltd. operates a **closed-source enterprise commercial platform**. API keys (`nvn_live_...` for production and `nvn_test_...` for sandbox testing) are provisioned directly by Novin Technologies Ltd. for paid enterprise customers and vetted VMS/BMS/ARC integration partners via **info@novin.uk**.

- **Zero self-serve key generation**: Keys are issued and rotated out-of-band by Novin Operations; there are no self-serve key-creation or control-plane endpoints in the SDK.
- **Zero proprietary AI inside the SDK**: The SDK contains zero detection logic and exposes zero internal AI models.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Report security findings privately to **security@novin.uk** with:
- Affected SDK language and version (`novin-sdk`, `@novin/sdk`, `Novin.Sdk`, or Go module)
- Minimal reproduction steps or proof-of-concept
- Potential impact assessment

We acknowledge reports within 24 hours and target remediation within 72 hours for critical issues.

## Integrator Security Checklist

1. **Always verify webhook signatures** using `verify_webhook_signature` / `verifyWebhookSignature` / `WebhookSecurity.VerifySignature` / `VerifyWebhookSignature` against the raw HTTP request bytes before parsing JSON (`X-Novin-Signature-256` dual-HMAC with timestamp tolerance and replay protection).
2. **Never disable HTTPS enforcement** in production (`allow_insecure_http=False` / `allowInsecureHttp: false`). Redirects are blocked to prevent Bearer token leakage.
3. **Never send raw RTSP credentials** to Novin Cloud; keep camera credentials strictly inside your local VMS/BMS/ARC connector and upload only short-lived presigned snapshots/clips.
4. **Use least-privilege provisioned API keys** (`nvn_live_...`) bound to your integration scopes, and contact **info@novin.uk** for key rotation or revocation.
5. **Use `nvn_test_...` keys** in CI and local development for deterministic sandbox testing.
