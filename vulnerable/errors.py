"""Errors the app raises on purpose. Callers can catch TicketdeskError."""


class TicketdeskError(Exception):
    """Base class for every deliberate refusal."""


class NotFound(TicketdeskError):
    """The record does not exist, or the caller may not see it."""


class InvalidInput(TicketdeskError):
    """A caller-supplied value was rejected."""


class InvalidSignature(TicketdeskError):
    """A webhook signature did not match."""


class ConfigurationError(TicketdeskError):
    """The app is missing configuration it needs to run safely."""
