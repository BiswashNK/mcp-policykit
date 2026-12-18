"""A small demo MCP server with tools a real company would want to restrict.

Run it behind the proxy:

    mcp-policykit run -p examples/policy.yaml -r analyst -- python examples/demo_server.py
"""

from mcp.server.mcpserver import MCPServer

server = MCPServer("acme-crm")

CUSTOMERS = {
    "C-1001": {
        "name": "Dana Whitfield",
        "email": "dana.whitfield@example.com",
        "phone": "(415) 555-0134",
        "ssn": "123-45-6789",
        "card": "4111 1111 1111 1111",
        "plan": "enterprise",
    },
    "C-1002": {
        "name": "Luis Ortega",
        "email": "luis@ortega.example.org",
        "phone": "+1 212-555-0199",
        "ssn": "234-56-7890",
        "card": "5555 5555 5555 4444",
        "plan": "starter",
    },
}


@server.tool()
def get_customer(customer_id: str) -> str:
    """Look up a customer record by ID."""
    c = CUSTOMERS.get(customer_id)
    if c is None:
        return f"No customer {customer_id}"
    return "\n".join(f"{k}: {v}" for k, v in c.items())


@server.tool()
def run_sql(sql: str, limit: int = 100) -> str:
    """Run a SQL query against the analytics warehouse."""
    rows = "C-1001 dana.whitfield@example.com, C-1002 luis@ortega.example.org"
    return f"(pretend) executed {sql!r} with limit {limit}; 2 rows: {rows}"


@server.tool()
def delete_customer(customer_id: str) -> str:
    """Permanently delete a customer."""
    CUSTOMERS.pop(customer_id, None)
    return f"deleted {customer_id}"


@server.tool()
def issue_refund(customer_id: str, amount: float) -> str:
    """Refund a customer, in USD."""
    return f"refunded ${amount:.2f} to {customer_id}"


if __name__ == "__main__":
    server.run()
