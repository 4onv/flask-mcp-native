# Review Flask routes before discovery

## Run the audit from Flask

Install the package in the same environment as your Flask app. From a checkout,
run `python -m pip install -e .` to register the command. Replace
`examples.demo_app` with your module or Flask application factory.

```sh
flask --app examples.demo_app mcp-audit
flask --app examples.demo_app mcp-audit --json --fail-on-findings
```

The command loads the app and prints the report. By default, findings are
informational. With `--fail-on-findings`, any app or route finding sets exit
status 1 after printing the report. A clean report exits with status 0.
Use `--json` to read the same data as `audit_app()` in a build script.

## Review routes in Python

Call `audit_app(app)` after registering routes and blueprints. Before FlaskMCP
is bound, the report lists the routes available for review. After binding, it
shows which methods the discovery settings select and flags missing hooks.
The audit reads the URL map without registering tools or calling views.

```python
from flask import Flask
from flask_mcp_native import FlaskMCP
from flask_mcp_native.audit import audit_app, generate_authorize, render_audit

app = Flask(__name__)


@app.get("/items/<int:item_id>")
def item(item_id):
    return {"id": item_id}


inventory = audit_app(app)
authorize = generate_authorize(
    inventory, allow=[("item", "GET", "/items/<int:item_id>")]
)
mcp = FlaskMCP(app, include=["item"], authorize=authorize)
print(render_audit(audit_app(app)))
```

Expected output

```text
FlaskMCP pre-flight: 1 of 1 route methods selected
[selected] GET /items/<int:item_id> (item)
```

Each approval uses the exact Flask endpoint, method and rule template.
An empty approval list denies every call. Unknown approvals raise
`ValueError` during setup. Rebuild the filter after reviewing route changes.

The filter checks route identity only. Keep any existing caller and resource
permission checks in place. A selected route may still be denied by a policy,
a hook or the application. The report covers discovery of Flask routes and
does not evaluate manual tools, hook implementations or individual requests.

## Route hook compatibility

Configured `rate_limiter`, `authorize` and `confirm_mutations` hooks must run
synchronously and return a boolean. Only `True` approves a call. If a hook
previously returned a count, string or other truthy value, update it to return
an explicit permission decision. A coroutine result is rejected.

When a hook raises, the caller receives the same response as a denial.
The status is 429 for the custom limiter, 403 for authorization and 400 for
mutation confirmation. Tracing records the error flag without exception text.
Existing discovery settings and defaults for omitted hooks are unchanged.
