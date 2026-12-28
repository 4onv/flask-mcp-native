# Review Flask routes before discovery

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
