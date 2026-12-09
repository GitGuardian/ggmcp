"""The production Sentry configuration with a transport that keeps captured payloads in memory."""

import sentry_sdk
from sentry_sdk.transport import Transport

from gg_api_core.sentry_integration import init_sentry


class _CollectingTransport(Transport):
    """Keep captured Sentry events and transactions in memory."""

    def __init__(self, events: list[dict], transactions: list[dict]):
        super().__init__()
        self._events = events
        self._transactions = transactions

    def capture_envelope(self, envelope) -> None:
        event = envelope.get_event()
        if event is not None:
            self._events.append(event)
        transaction = envelope.get_transaction_event()
        if transaction is not None:
            self._transactions.append(transaction)


def init_local_sentry(monkeypatch, events: list[dict], transactions: list[dict]) -> None:
    """Initialize the production Sentry configuration with a local transport."""
    real_init = sentry_sdk.init

    def init_with_local_transport(**kwargs):
        return real_init(**kwargs, transport=_CollectingTransport(events, transactions))

    monkeypatch.setattr(sentry_sdk, "init", init_with_local_transport)
    monkeypatch.setenv("SENTRY_DSN", "https://public@localhost/1")
    assert init_sentry() is True
