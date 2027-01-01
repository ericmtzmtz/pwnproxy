"""REST API routers."""
from pwnproxy.transport.rest.agent_policies import router as agent_policies
from pwnproxy.transport.rest.agents import router as agents
from pwnproxy.transport.rest.auth import router as auth
from pwnproxy.transport.rest.cartographer import router as cartographer
from pwnproxy.transport.rest.cartographer_capture import router as cartographer_capture
from pwnproxy.transport.rest.cartographer_discards import router as cartographer_discards
from pwnproxy.transport.rest.crawler import router as crawler
from pwnproxy.transport.rest.docs import router as docs
from pwnproxy.transport.rest.external_tools import router as external_tools
from pwnproxy.transport.rest.findings import router as findings
from pwnproxy.transport.rest.flow_replay import router as flow_replay
from pwnproxy.transport.rest.health import router as health
from pwnproxy.transport.rest.hunt import router as hunt
from pwnproxy.transport.rest.interceptor import router as interceptor
from pwnproxy.transport.rest.intruder import router as intruder
from pwnproxy.transport.rest.notifications import router as notifications
from pwnproxy.transport.rest.oob import router as oob
from pwnproxy.transport.rest.plugin_config import router as plugin_config
from pwnproxy.transport.rest.plugins import router as plugins
from pwnproxy.transport.rest.proxy import router as proxy
from pwnproxy.transport.rest.pwnagent import router as pwnagent
from pwnproxy.transport.rest.pwnagent_lessons import router as pwnagent_lessons
from pwnproxy.transport.rest.pwnagent_limits import router as pwnagent_limits
from pwnproxy.transport.rest.pwnagent_reports import router as pwnagent_reports
from pwnproxy.transport.rest.pwnagent_schedules import router as pwnagent_schedules
from pwnproxy.transport.rest.repeater import router as repeater
from pwnproxy.transport.rest.reports import router as reports
from pwnproxy.transport.rest.scanners import router as scanners
from pwnproxy.transport.rest.session import router as session
from pwnproxy.transport.rest.stats import router as stats
from pwnproxy.transport.rest.tasks import router as tasks
from pwnproxy.transport.rest.tokens import router as tokens
from pwnproxy.transport.rest.traffic import router as traffic
from pwnproxy.transport.rest.workers import router as workers

__all__ = [
    "agent_policies",
    "agents",
    "auth",
    "cartographer",
    "cartographer_capture",
    "cartographer_discards",
    "crawler",
    "docs",
    "external_tools",
    "findings",
    "flow_replay",
    "health",
    "hunt",
    "interceptor",
    "intruder",
    "notifications",
    "oob",
    "plugin_config",
    "plugins",
    "proxy",
    "pwnagent",
    "pwnagent_lessons",
    "pwnagent_limits",
    "pwnagent_reports",
    "pwnagent_schedules",
    "repeater",
    "reports",
    "scanners",
    "session",
    "stats",
    "tasks",
    "tokens",
    "traffic",
    "workers",
]
