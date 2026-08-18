import struct
import sys
import unittest
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
import station_conformance as conformance  # noqa: E402


def u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def text(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return u64(len(encoded)) + encoded


def component_set(components: dict[str, bytes]) -> str:
    projection = bytearray(b"astrid:station:component-set:v1\0")
    projection += u64(len(components))
    for path, content in sorted(components.items()):
        projection += text(path)
        projection += u64(len(content))
        projection += content
    return conformance._blake3(bytes(projection)).hex()


def capability_projection() -> str:
    fields: list[tuple[str, str, bool | list[str]]] = [
        ("flag", "uplink", True),
        ("values", "net", ["a.example", "b.example", "z.example"]),
        ("values", "kv", ["cache"]),
        ("values", "fs_read", ["/tmp"]),
        ("values", "fs_write", ["/var/tmp"]),
        ("values", "host_process", ["npx"]),
        ("flag", "allow_persistent", True),
        ("values", "net_bind", ["127.0.0.1:9000"]),
        ("values", "net_connect", ["api.example"]),
        ("values", "identity", ["sign"]),
        ("flag", "allow_prompt_injection", True),
    ]
    projection = bytearray(b"astrid:station:capability-claims:v1\0")
    projection += u64(len(fields))
    for kind, name, value in fields:
        projection += text(name)
        if kind == "flag":
            projection.append(int(value))
        else:
            values = value
            assert isinstance(values, list)
            projection += u64(len(values))
            for item in values:
                projection += text(item)
    return conformance._blake3(bytes(projection)).hex()


class DerivationVectors(unittest.TestCase):
    def test_multi_component_projection_matches_rust_golden(self) -> None:
        self.assertEqual(
            component_set(
                {
                    "b.wasm": b"\0asm\x01\0\0\x01",
                    "a.wasm": b"\0asm\x01\0\0\0",
                }
            ),
            "22a3b528e67e7dfd1678e1b5d72d30ee5b80a73853757880c9b49322d1f54e80",
        )

    def test_mcp_empty_component_and_wit_sets_match_rust_goldens(self) -> None:
        self.assertEqual(
            component_set({}),
            "bb15f6c79122a4792a94df86e11ace2828c37e842156a7d5eab2f009fa76df66",
        )
        empty_wit = b"astrid:station:wit-claims:v1\0" + u64(0)
        self.assertEqual(
            conformance._blake3(empty_wit).hex(),
            "891bb73f0dc290a09d790d6597d2a3dff4766a7e8ad6ef638b17bb362d264715",
        )

    def test_effective_component_capabilities_match_rust_golden(self) -> None:
        # Root net=[z,a] is merged with a component populating every field,
        # then arrays are byte-sorted/deduplicated and booleans are ORed.
        self.assertEqual(
            capability_projection(),
            "70778083da243647f1c2338eec7c2cf0c24528be1d26ba7867967058a042b626",
        )


if __name__ == "__main__":
    unittest.main()
