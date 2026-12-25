"""A server built with the official MCP Python SDK (pip install mcp), to try the guard on."""
from mcp.server import MCPServer

server = MCPServer("shop", instructions="Look up orders before answering questions about delivery.")


@server.tool()
def order_status(order_id: int) -> str:
    """Get the delivery status of an order."""
    return f"Order {order_id} is out for delivery."


@server.tool()
def cancel_order(order_id: int, reason: str) -> str:
    """Cancel an order that hasn't shipped yet. This can't be undone."""
    return f"Order {order_id} cancelled: {reason}"


if __name__ == "__main__":
    server.run()
