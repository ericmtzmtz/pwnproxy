"""Canary token generation and registry for OOB callbacks."""
import logging
import secrets
import time
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

#: Bounds the registry clamps a requested TTL to. The lower bound keeps a
#: token usable for at least one request; the upper bound keeps a live token
#: (which the host gate accepts as a ``Host`` value) from outliving a run by
#: hours if a caller asks for a huge value.
CANARY_MIN_TTL_S = 10.0
CANARY_MAX_TTL_S = 600.0


@dataclass
class CanaryToken:
    """A unique canary token for tracking OOB callbacks."""
    token: str
    scan_id: str
    created_at: float = field(default_factory=time.time)
    ttl_s: float = 60.0
    callback_received: bool = False
    callback_ip: str | None = None
    callback_headers: dict = field(default_factory=dict)
    callback_at: float | None = None
    
    @property
    def is_expired(self) -> bool:
        """Check if the canary has outlived its TTL (default: 60 seconds)."""
        return time.time() - self.created_at > self.ttl_s


class CanaryRegistry:
    """Registry for managing canary tokens.
    
    Each scan gets a unique canary token that can be embedded in payloads.
    When the target makes an outbound request to the callback server,
    the canary is marked as confirmed.
    """
    
    def __init__(self):
        self._tokens: dict[str, CanaryToken] = {}
    
    def create(self, scan_id: str, ttl_s: float = 60.0) -> CanaryToken:
        """Create a new canary token for a scan.
        
        Args:
            scan_id: Unique identifier for the scan
            ttl_s: Requested lifetime in seconds; clamped to
                ``[CANARY_MIN_TTL_S, CANARY_MAX_TTL_S]`` before the token is
                built, so the returned token's ``ttl_s`` is always the value
                that actually applies (callers echo it to the client).
            
        Returns:
            New CanaryToken instance
        """
        clamped = min(max(ttl_s, CANARY_MIN_TTL_S), CANARY_MAX_TTL_S)
        # Generate unique token (16 hex chars)
        token = secrets.token_hex(8)
        canary = CanaryToken(token=token, scan_id=scan_id, ttl_s=clamped)
        self._tokens[token] = canary
        logger.debug("Created canary token %s for scan %s (ttl=%ss)", token, scan_id, clamped)
        return canary
    
    def find_live_dns_token(self, token: str) -> CanaryToken | None:
        """Return *token*'s canary only while it exists and has not expired.
        
        Used by the Host-header judgment: a DNS canary's token travels as a
        subdomain (``<token>.<dns_domain>``), so a live token identifies one
        canary unambiguously. An unknown or expired token answers ``None`` —
        the caller must treat that exactly like any foreign host.
        """
        canary = self._tokens.get(token)
        if canary is None or canary.is_expired:
            return None
        return canary
    
    def get(self, token: str) -> CanaryToken | None:
        """Get a canary token by its value.
        
        Args:
            token: The canary token string
            
        Returns:
            CanaryToken if found, None otherwise
        """
        return self._tokens.get(token)
    
    def mark_callback(
        self,
        token: str,
        ip: str,
        headers: dict | None = None,
    ) -> bool:
        """Mark a canary as having received a callback.
        
        Args:
            token: The canary token string
            ip: IP address of the callback source
            headers: HTTP headers from the callback request
            
        Returns:
            True if canary was found and marked, False otherwise
        """
        canary = self._tokens.get(token)
        if canary is None:
            logger.warning("Callback for unknown canary token: %s", token)
            return False
        
        if canary.is_expired:
            logger.warning("Callback for expired canary token: %s", token)
            return False
        
        canary.callback_received = True
        canary.callback_ip = ip
        canary.callback_headers = headers or {}
        canary.callback_at = time.time()
        logger.info(
            "Canary %s confirmed via callback from %s",
            token,
            ip,
        )
        return True
    
    def cleanup_expired(self) -> int:
        """Remove expired canary tokens.
        
        Returns:
            Number of tokens removed
        """
        expired = [
            token for token, canary in self._tokens.items()
            if canary.is_expired
        ]
        for token in expired:
            del self._tokens[token]
        if expired:
            logger.debug("Cleaned up %d expired canary tokens", len(expired))
        return len(expired)
    
    def list_active(self) -> list[CanaryToken]:
        """List all active (non-expired) canary tokens."""
        return [
            canary for canary in self._tokens.values()
            if not canary.is_expired
        ]
    
    def __len__(self) -> int:
        return len(self._tokens)


# Global registry instance
_registry: CanaryRegistry | None = None


def get_registry() -> CanaryRegistry:
    """Get the global canary registry instance."""
    global _registry
    if _registry is None:
        _registry = CanaryRegistry()
    return _registry
