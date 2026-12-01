"""Aggregate one integer sensor batch through Entanglement's generated WIT bindings."""
import json

from componentize_py_types import Err
import wit_world
from wit_world.imports import host_info
from wit_world.imports.types import PluginError_InvalidInput


class WitWorld(wit_world.WitWorld):
    def run(self, input: bytes) -> bytes:
        try:
            if len(input) > 65536:
                raise ValueError("batch exceeds 64 KiB")
            batch = json.loads(input.decode("utf-8"))
            if not isinstance(batch, dict):
                raise ValueError("expected an object")
            series, nonce, readings = batch["series"], batch["nonce"], batch["readings"]
            if not isinstance(series, str) or not isinstance(nonce, str):
                raise ValueError("series and nonce must be strings")
            if not isinstance(readings, list) or not 1 <= len(readings) <= 4096:
                raise ValueError("readings must contain 1 to 4096 integers")
            if any(type(value) is not int for value in readings):
                raise ValueError("readings must be integers")
        except (UnicodeError, KeyError, ValueError, RecursionError) as exc:
            raise Err(PluginError_InvalidInput(str(exc))) from exc
        result = {
            "series": series,
            "nonce": nonce,
            "count": len(readings),
            "sum": sum(readings),
            "min": min(readings),
            "max": max(readings),
            "plugin": host_info.get().plugin_id,
        }
        return json.dumps(result, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
