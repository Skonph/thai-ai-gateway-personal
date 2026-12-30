"""Thai AI Gateway — Personal Edition."""

__version__ = "1.1.2"
__core_gateway_pin__ = "1.6.0"
__policy_bundle_version__ = "policy-v1.0.0"

try:
    import thai_ai_gateway as _core_gw

    __core_gateway_version__ = str(getattr(_core_gw, "__version__", __core_gateway_pin__))
except Exception:
    __core_gateway_version__ = __core_gateway_pin__
