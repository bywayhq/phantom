"""Registry assembly controls do not build or load native code."""

import base64
import copy
import hashlib
import http.client
import importlib.util
import io
import json
import os
import socket
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

SPEC = importlib.util.spec_from_file_location(
    "node_registry", Path(__file__).parents[1] / "node_registry.py"
)
registry = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(registry)
node = registry.load_module(
    "registry_test_node", registry.ROOT / "scripts/release/node_artifact.py"
)
promotion = registry.load_module(
    "registry_test_promotion", registry.ROOT / "scripts/release/promote_prebuilds.py"
)
tools = node.artifact_tools()
REVISION = "a" * 40
VERSION = "0.2.0"


def tar(path, files):
    with tarfile.open(path, "w:gz") as archive:
        for name, raw in files.items():
            entry = tarfile.TarInfo("package/" + name)
            entry.size = len(raw)
            archive.addfile(entry, io.BytesIO(raw))


class RegistryAssemblyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git = {
            "Cargo.lock": b"locked cargo\n",
            "bindings/node/package-lock.json": b"locked npm\n",
        }
        for name in (*node.SOURCES, "package.json"):
            self.git["bindings/node/" + name] = (
                (registry.ROOT / "bindings/node" / name)
                .read_bytes()
                .replace(b"\r\n", b"\n")
            )
        for name in ("LICENSE-MIT", "LICENSE-APACHE"):
            self.git[name] = (registry.ROOT / name).read_bytes().replace(b"\r\n", b"\n")
        self.source = json.loads(self.git["bindings/node/package.json"])
        self.source["version"] = VERSION
        self.git["bindings/node/package.json"] = json.dumps(self.source).encode()

    def candidate(self, target):
        directory = self.root / target
        directory.mkdir()
        payload = {name: self.git["bindings/node/" + name] for name in node.SOURCES}
        payload.update(
            {name: self.git[name] for name in ("LICENSE-MIT", "LICENSE-APACHE")}
        )
        payload["package.json"] = json.dumps(
            node.package_metadata(self.source, VERSION, target)
        ).encode()
        payload["phantom.node"] = ("never executed " + target).encode()
        payload["notices/package/LICENSE"] = b"original native license text"
        payload["notices/rust-runtime/LICENSE"] = b"original runtime notice"
        notices = [
            {
                "name": "native",
                "version": "1.0.0",
                "notices": [
                    {
                        "file": "package/LICENSE",
                        "sha256": registry.sha256(payload["notices/package/LICENSE"]),
                    }
                ],
            }
        ]
        payload["notices/inventory.json"] = json.dumps(notices).encode()
        receipt = {
            "schema": 1,
            "source_revision": REVISION,
            "version": VERSION,
            "target": target,
            "profile": "release",
            "package": node.PACKAGE,
            "cargo_lock_sha256": registry.sha256(self.git["Cargo.lock"]),
            "npm_lock_sha256": registry.sha256(
                self.git["bindings/node/package-lock.json"]
            ),
            "tested_host": {
                "system": promotion.TARGETS[target][0],
                "machine": sorted(promotion.TARGETS[target][1])[0],
            },
            "rustc": "test compiler",
            "cargo": "test cargo",
            "notices": notices,
            "native_linkage": [{"tool": "test linkage"}],
            "native_sha256": registry.sha256(payload["phantom.node"]),
            "installation_checks": [
                {
                    "runtime": {"versions": {"node": f"{major}.0.0"}},
                    "installation": {"version": VERSION},
                    "typescript": "locked compiler; CJS and ESM consumers passed",
                    "loopback_checks": {
                        "tests": 19,
                        "pass": 19,
                        "skipped": 0,
                        "fail": 0,
                        "cancelled": 0,
                        "todo": 0,
                    },
                }
                for major in (22, 24)
            ],
        }
        self.write_candidate(directory, payload, receipt)
        return directory, payload, receipt

    def write_candidate(self, directory, payload, receipt):
        filename = f"byway-phantom-{VERSION}.tgz"
        archive = directory / filename
        tar(archive, payload)
        receipt["archive_sha256"] = tools.digest(archive)
        receipt["payload_sha256"] = {
            "package/" + name: registry.sha256(raw) for name, raw in payload.items()
        }
        tools.write_json(directory / "verification.json", receipt)
        (directory / "SHA256SUMS").write_text(
            f"{tools.digest(archive)}  {filename}\n", newline="\n"
        )

    def read(self, directory):
        return registry.read_candidate(
            directory, REVISION, VERSION, self.git, node, promotion
        )

    def test_every_exact_candidate_retain_native_and_notice_bytes(self):
        for target in registry.PACKAGES:
            directory, payload, receipt = self.candidate(target)
            actual_target, actual, identity, raw = self.read(directory)
            self.assertEqual(actual_target, target)
            self.assertEqual(actual, payload)
            self.assertEqual(json.loads(raw), receipt)
            self.assertEqual(identity["archive_sha256"], receipt["archive_sha256"])

    def test_public_metadata_has_exact_identities_dependencies_and_host_filters(self):
        packages = registry.manifests(self.source, VERSION, node)
        self.assertEqual(len(packages), 8)
        self.assertEqual(
            packages[node.PACKAGE]["optionalDependencies"],
            dict.fromkeys(registry.PACKAGES.values(), VERSION),
        )
        self.assertNotIn("phantom.node", packages[node.PACKAGE]["files"])
        for target, name in registry.PACKAGES.items():
            self.assertEqual(packages[name]["os"], [node.TARGETS[target][0]])
            self.assertEqual(packages[name]["cpu"], [node.TARGETS[target][1]])
            libc = "musl" if target.endswith("musl") else "glibc"
            self.assertEqual(
                packages[name].get("libc"), [libc] if "linux" in target else None
            )
        for package in packages.values():
            self.assertNotIn("private", package)
            self.assertNotIn("scripts", package)
            self.assertEqual(package["publishConfig"], {"access": "public"})

    def test_wrong_source_version_target_or_incomplete_runtime_receipt_fails(self):
        directory, payload, original = self.candidate(next(iter(registry.PACKAGES)))
        for field, value in [
            ("source_revision", "b" * 40),
            ("version", "0.3.0"),
            ("target", "other"),
            ("installation_checks", []),
        ]:
            with self.subTest(field=field):
                receipt = {**original, field: value}
                self.write_candidate(directory, payload, receipt)
                with self.assertRaises(ValueError):
                    self.read(directory)

    def test_missing_extra_or_modified_files_do_not_pass_payload_identity(self):
        directory, payload, receipt = self.candidate(next(iter(registry.PACKAGES)))
        (directory / "unexpected").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "three verified"):
            self.read(directory)
        (directory / "unexpected").unlink()
        with (directory / f"byway-phantom-{VERSION}.tgz").open("ab") as output:
            output.write(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.read(directory)
        self.write_candidate(directory, payload, receipt)
        (directory / "SHA256SUMS").unlink()
        with self.assertRaisesRegex(ValueError, "three verified"):
            self.read(directory)

    def test_changed_facade_addon_or_notice_is_rejected_even_with_new_archive_hash(
        self,
    ):
        directory, original, original_receipt = self.candidate(
            next(iter(registry.PACKAGES))
        )
        for file in ("index.cjs", "phantom.node", "notices/package/LICENSE"):
            payload, receipt = copy.deepcopy(original), copy.deepcopy(original_receipt)
            payload[file] += b"changed"
            self.write_candidate(directory, payload, receipt)
            with self.subTest(file=file), self.assertRaises(ValueError):
                self.read(directory)

    def test_only_exact_windows_checkout_conversion_is_accepted(self):
        canonical = b"one\ntwo\n"
        windows = "x86_64-pc-windows-msvc"
        self.assertTrue(
            registry.source_bytes(canonical.replace(b"\n", b"\r\n"), canonical, windows)
        )
        for actual in (b"one\r\nchanged\r\n", b"one\r\r\ntwo\r\n", b"one\r\ntwo\n"):
            self.assertFalse(registry.source_bytes(actual, canonical, windows))
        self.assertFalse(
            registry.source_bytes(
                canonical.replace(b"\n", b"\r\n"), canonical, "x86_64-unknown-linux-gnu"
            )
        )

    def test_unsafe_and_duplicate_archive_members_fail_before_staging(self):
        for names in (
            ["../escape"],
            ["a", "A"],
            ["a/../escape"],
            ["a\\b"],
            ["AUX.txt"],
            ["a./b"],
        ):
            archive = self.root / "unsafe.tgz"
            tar(archive, dict.fromkeys(names, b"bad"))
            with self.subTest(names=names), self.assertRaises(ValueError):
                registry.archive_payload(archive, 1024**2)

    def test_pack_output_matches_staged_metadata_and_files(self):
        staging, packed = self.root / "staging", self.root / "packed"
        staging.mkdir()
        packed.mkdir()
        (staging / "index.cjs").write_bytes(b"not executed")
        metadata = registry.manifests(self.source, VERSION, node)[node.PACKAGE]

        def run(args, **options):
            self.assertIn("--ignore-scripts", args)
            self.assertEqual(options["env"], {"isolated": "yes"})
            filename = f"byway-phantom-{VERSION}.tgz"
            tar(packed / filename, {p.name: p.read_bytes() for p in staging.iterdir()})
            return json.dumps([{"filename": filename}]).encode()

        result = registry.pack_package(
            staging,
            packed,
            metadata,
            Path("node"),
            Path("npm"),
            SimpleNamespace(run=run),
            node,
            tools,
            {"isolated": "yes"},
        )
        self.assertEqual(result["sha256"], tools.digest(packed / result["archive"]))
        self.assertEqual(json.loads((staging / "package.json").read_text()), metadata)

    def test_assembly_rejects_duplicate_targets_without_running_npm(self):
        directory, _, _ = self.candidate(next(iter(registry.PACKAGES)))
        commands = SimpleNamespace(
            run=lambda args: (
                REVISION.encode()
                if args[:2] == ["git", "rev-parse"]
                else self.git[args[-1].split(":", 1)[1]]
            )
        )
        fake_tools = SimpleNamespace(Commands=lambda _: commands)
        fake_node = SimpleNamespace(**vars(node))
        fake_node.artifact_tools = lambda: fake_tools
        args = SimpleNamespace(
            source_revision=REVISION,
            candidate=[directory] * len(registry.PACKAGES),
            output=self.root / "output",
        )
        with (
            patch.object(registry, "load_module", side_effect=[fake_node, promotion]),
            self.assertRaisesRegex(ValueError, "duplicate"),
        ):
            registry.assemble(args)
        self.assertFalse((args.output / "assembled").exists())

    def test_assembly_publishes_every_exact_payload_only_after_every_pack_passes(self):
        self.assembly_flow(fail_pack=False)

    def test_publish_is_a_dry_run_and_refuses_other_published_bytes(self):
        output = self.assembly_flow(fail_pack=False)
        args = SimpleNamespace(assembly=output, source_revision=REVISION, publish=False)
        uploads = []
        with (
            patch.object(registry, "load_module", side_effect=[node, promotion] * 2),
            patch.object(registry, "published_integrity", return_value=None),
            patch.object(
                registry.subprocess, "run", side_effect=lambda a, **_: uploads.append(a)
            ),
        ):
            registry.publish(args)
            self.assertEqual(len(uploads), len(registry.PACKAGES) + 1)
            self.assertTrue(all(call[-1] == "--dry-run" for call in uploads))
            self.assertIn(f"byway-phantom-{VERSION}.tgz", uploads[-1][2])
            uploads.clear()
            registry.published_integrity.return_value = "sha512-other"
            with self.assertRaisesRegex(ValueError, "other bytes"):
                registry.publish(args)
            self.assertFalse(uploads)

    def test_failed_pack_keeps_evidence_without_an_assembled_result(self):
        self.assembly_flow(fail_pack=True)

    def test_fixture_serves_only_exact_package_versions_and_archive_integrity(self):
        output = self.assembly_flow(fail_pack=False)
        manifest = registry.read_assembly(output, REVISION, node, promotion)
        with registry.registry_fixture(manifest["packages"], output) as (
            address,
            requests,
        ):
            for package in manifest["packages"]:
                with urlopen(
                    address + "/" + package["name"].replace("/", "%2f"), timeout=2
                ) as response:
                    document = json.load(response)
                self.assertEqual(list(document["versions"]), [VERSION])
                self.assertEqual(document["name"], package["name"])
                distribution = document["versions"][VERSION]["dist"]
                with urlopen(distribution["tarball"], timeout=2) as response:
                    raw = response.read()
                self.assertEqual(raw, (output / package["archive"]).read_bytes())
                self.assertEqual(
                    distribution["integrity"],
                    "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode(),
                )
            for request, status in (
                (address + "/not-an-allowed-package", 404),
                (address + "/@byway/phantom?write=true", 404),
                (Request(address + "/@byway/phantom", method="POST", data=b"no"), 405),
            ):
                with self.assertRaises(HTTPError) as caught:
                    urlopen(request, timeout=2)
                self.assertEqual(caught.exception.code, status)
                caught.exception.close()
        self.assertEqual(len(requests), 19)

    def test_fixture_consumes_split_post_body_before_returning_complete_405(self):
        output = self.assembly_flow(fail_pack=False)
        manifest = registry.read_assembly(output, REVISION, node, promotion)
        ready = threading.Event()
        operations, consumed = [], bytearray()
        original_setup = registry.http.server.BaseHTTPRequestHandler.setup
        original_error = registry.http.server.BaseHTTPRequestHandler.send_error

        def setup(handler):
            original_setup(handler)
            reader = handler.rfile

            def read(length):
                operations.append(("read", length))
                ready.set()
                raw = reader.read(length)
                consumed.extend(raw)
                return raw

            handler.rfile = SimpleNamespace(
                read=read, readline=reader.readline, close=reader.close
            )

        def send_error(handler, status, *args, **kwargs):
            operations.append(("response", status, bytes(consumed)))
            ready.set()
            return original_error(handler, status, *args, **kwargs)

        with (
            patch.object(registry.http.server.BaseHTTPRequestHandler, "setup", setup),
            patch.object(
                registry.http.server.BaseHTTPRequestHandler, "send_error", send_error
            ),
            registry.registry_fixture(manifest["packages"], output) as (
                address,
                requests,
            ),
        ):
            address = urlsplit(address)
            with socket.create_connection(
                (address.hostname, address.port), timeout=2
            ) as peer:
                peer.sendall(
                    b"POST /@byway/phantom HTTP/1.1\r\n"
                    b"Host: localhost\r\nContent-Length: 2\r\n\r\n"
                )
                self.assertTrue(ready.wait(2), "fixture neither read nor responded")
                # The two body writes are independent of the handler's read boundaries.
                peer.sendall(b"n")
                peer.sendall(b"o")
                with http.client.HTTPResponse(peer) as response:
                    response.begin()
                    self.assertEqual(response.status, 405)
                    self.assertTrue(response.read())
            self.assertEqual(operations, [("read", 2), ("response", 405, b"no")])
            self.assertEqual(requests, [{"path": "/@byway/phantom", "status": 405}])

    def test_fixture_bounds_rejected_post_framing_before_reading(self):
        output = self.assembly_flow(fail_pack=False)
        manifest = registry.read_assembly(output, REVISION, node, promotion)
        handlers = []
        original_init = registry.http.server.HTTPServer.__init__

        def server_init(server, address, handler):
            handlers.append(handler)
            original_init(server, address, handler)

        with (
            patch.object(registry.http.server.HTTPServer, "__init__", server_init),
            registry.registry_fixture(manifest["packages"], output),
        ):
            handler_type = handlers[0]

        for headers, body, status, expected_read in (
            ([], b"", 405, None),
            ([("Content-Length", "0")], b"", 405, None),
            ([("Content-Length", "000002")], b"no", 405, 2),
            ([("Content-Length", "65536")], b"a" * 65536, 405, 65536),
            ([("Content-Length", "65537")], b"", 413, None),
            ([("Content-Length", "9" * 5000)], b"", 413, None),
            ([("Content-Length", "+2")], b"", 400, None),
            ([("Content-Length", "-1")], b"", 400, None),
            ([("Content-Length", "1.0")], b"", 400, None),
            ([("Content-Length", "\u00a02")], b"", 400, None),
            ([("Content-Length", "")], b"", 400, None),
            ([("Content-Length", "\u0662")], b"", 400, None),
            ([("Content-Length", "2"), ("Content-Length", "2")], b"", 400, None),
            ([("Transfer-Encoding", "chunked")], b"", 400, None),
            (
                [("Transfer-Encoding", "identity"), ("Content-Length", "2")],
                b"",
                400,
                None,
            ),
            ([("Content-Length", "2")], b"n", 400, 2),
        ):
            with self.subTest(headers=headers):
                handler = object.__new__(handler_type)
                handler.headers = http.client.HTTPMessage()
                for name, value in headers:
                    handler.headers.add_header(name, value)
                handler.path = "/@byway/phantom"
                reader = io.BytesIO(body)
                handler.rfile = SimpleNamespace(read=Mock(wraps=reader.read))
                handler.send_error = Mock()
                handler.do_POST()
                handler.send_error.assert_called_once_with(status)
                if expected_read is None:
                    handler.rfile.read.assert_not_called()
                else:
                    handler.rfile.read.assert_called_once_with(expected_read)

        handler.headers = http.client.HTTPMessage()
        handler.headers.add_header("Content-Length", "2")
        handler.rfile = SimpleNamespace(read=Mock(side_effect=TimeoutError))
        handler.send_error = Mock()
        handler.do_POST()
        handler.send_error.assert_called_once_with(408)
        handler.rfile.read.assert_called_once_with(2)

    def test_assembly_input_tampering_and_incompatible_installed_packages_fail(self):
        output = self.assembly_flow(fail_pack=False)
        manifest = registry.read_assembly(output, REVISION, node, promotion)
        consumer = self.root / "consumer"
        selected = registry.PACKAGES["x86_64-pc-windows-msvc"]
        self.install_payloads(consumer, manifest["packages"], output, selected)
        registry.installed_payloads(consumer, manifest["packages"], selected, tools)
        extra = (
            consumer
            / "node_modules"
            / next(name for name in registry.PACKAGES.values() if name != selected)
        )
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "incompatible"):
            registry.installed_payloads(consumer, manifest["packages"], selected, tools)
        extra.rmdir()
        linux = registry.PACKAGES["x86_64-unknown-linux-gnu"]
        both = self.root / "both-libc"
        self.install_payloads(both, manifest["packages"], output, linux)
        (both / "node_modules" / linux.replace("-gnu", "-musl")).mkdir()
        registry.installed_payloads(both, manifest["packages"], linux, tools)
        (consumer / "node_modules" / selected / "phantom.node").write_bytes(
            b"changed native input"
        )
        with self.assertRaisesRegex(ValueError, "payload differs"):
            registry.installed_payloads(consumer, manifest["packages"], selected, tools)
        archive = output / manifest["packages"][0]["archive"]
        archive.write_bytes(b"changed archive")
        with self.assertRaisesRegex(ValueError, "archive hash"):
            registry.read_assembly(output, REVISION, node, promotion)

    @staticmethod
    def install_payloads(consumer, packages, directory, selected):
        for package in packages:
            if package["name"] not in {node.PACKAGE, selected}:
                continue
            for name, raw in registry.archive_payload(
                directory / package["archive"], node.MAX_ARCHIVE_BYTES
            ).items():
                destination = consumer / "node_modules" / package["name"] / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)

    def test_install_checker_uses_name_resolution_fresh_lock_install_and_shared_checks(
        self,
    ):
        self.install_flow(fail_public=False)

    def test_failed_public_check_never_writes_install_verification(self):
        self.install_flow(fail_public=True)

    def install_flow(self, *, fail_public):
        assembly = self.assembly_flow(fail_pack=False)
        manifest = registry.read_assembly(assembly, REVISION, node, promotion)
        target = "x86_64-pc-windows-msvc"
        selected = registry.PACKAGES[target]
        calls, public_calls = [], []
        output = self.root / "installation"
        source = self.git["bindings/node/package.json"]
        owner = self

        class Commands:
            def __init__(self, logs):
                logs.mkdir(parents=True)

            def run(self, args, **options):
                calls.append((args, options))
                if args[:2] == ["git", "rev-parse"]:
                    return REVISION.encode()
                if args[:2] == ["git", "show"]:
                    return source
                owner.assertIn("--ignore-scripts", args)
                owner.assertIn("--no-audit", args)
                owner.assertFalse(
                    any(key.startswith("npm_config_") for key in options["env"])
                )
                owner.assertEqual(
                    {
                        key
                        for key in options["env"]
                        if key.upper().startswith("NPM_CONFIG_")
                    },
                    {
                        "NPM_CONFIG_USERCONFIG",
                        "NPM_CONFIG_GLOBALCONFIG",
                        "NPM_CONFIG_UPDATE_NOTIFIER",
                    },
                )
                owner.assertEqual(
                    Path(options["env"]["NPM_CONFIG_USERCONFIG"]).read_bytes(), b""
                )
                owner.assertFalse(
                    any(
                        str(value).startswith("file:") or str(value).endswith(".tgz")
                        for value in args
                    )
                )
                address = args[args.index("--registry") + 1]
                with urlopen(address + "/@byway%2fphantom", timeout=2) as response:
                    json.load(response)
                consumer = options["cwd"]
                owner.install_payloads(
                    consumer, manifest["packages"], assembly, selected
                )
                if "install" in args:
                    owner.assertEqual(args[-1], f"@byway/phantom@{VERSION}")
                    (consumer / "package-lock.json").write_text('{"controlled":"lock"}')
                else:
                    owner.assertIn("ci", args)
                    owner.assertEqual(
                        (consumer / "package-lock.json").read_text(),
                        '{"controlled":"lock"}',
                    )
                return b""

        def public_checks(*args):
            public_calls.append(args)
            self.assertEqual(args[-1], selected)
            if fail_public:
                raise ValueError("controlled installed API failure")
            return {
                "installation": {"version": VERSION},
                "loopback_checks": {"pass": 19},
            }

        fake_tools = SimpleNamespace(**vars(tools))
        fake_tools.Commands = Commands
        fake_node = SimpleNamespace(**vars(node))
        fake_node.artifact_tools = lambda: fake_tools
        fake_node.runtime = lambda executable, major, *_: (
            executable,
            Path("npm-cli.js"),
            {"versions": {"node": f"{major}.0.0"}},
        )
        fake_node.public_checks = public_checks
        args = SimpleNamespace(
            assembly=assembly,
            output=output,
            target=target,
            node22=Path("node22"),
            node24=Path("node24"),
        )
        with (
            patch.object(registry, "load_module", side_effect=[fake_node, promotion]),
            patch.dict(
                os.environ,
                {
                    "npm_config_userconfig": "unexpected-host-config",
                    "npm_config_registry": "https://unexpected.invalid",
                    "npm_config_omit": "optional",
                },
            ),
        ):
            if fail_public:
                with self.assertRaisesRegex(ValueError, "controlled installed API"):
                    registry.check_install(args)
                self.assertFalse((output / "verification.json").exists())
                self.assertTrue((output / "logs").exists())
                return
            receipt = json.loads(registry.check_install(args).read_text())
        self.assertEqual(len(public_calls), 2)
        self.assertEqual(len(receipt["checks"]), 2)
        installs = [(args, options) for args, options in calls if "--registry" in args]
        self.assertEqual(len(installs), 4)
        self.assertEqual(
            len({args[args.index("--cache") + 1] for args, _ in installs}), 4
        )
        self.assertTrue(
            all(
                not options["cwd"].is_relative_to(registry.ROOT)
                for _, options in installs
            )
        )
        self.assertTrue(
            all(request["status"] == 200 for request in receipt["registry_requests"])
        )
        self.assertIn("no public registry publication", receipt["scope"])

    def assembly_flow(self, *, fail_pack):
        candidates = [self.candidate(target)[0] for target in registry.PACKAGES]
        npm, executable = self.root / "npm-cli.js", self.root / "node"
        npm.touch()
        executable.touch()
        git = self.git
        calls = []

        class Commands:
            def __init__(self, logs):
                logs.mkdir(parents=True)

            def run(self, args, **options):
                calls.append(args)
                if args[:2] == ["git", "rev-parse"]:
                    return REVISION.encode()
                if args[:2] == ["git", "show"]:
                    return git[args[-1].split(":", 1)[1]]
                if "pack" in args:
                    if fail_pack and sum("pack" in call for call in calls) == 3:
                        raise ValueError("controlled pack failure")
                    staging = options["cwd"]
                    package = json.loads((staging / "package.json").read_text())
                    filename = (
                        package["name"].removeprefix("@").replace("/", "-")
                        + f"-{VERSION}.tgz"
                    )
                    packed = Path(args[args.index("--pack-destination") + 1])
                    tar(
                        packed / filename,
                        {
                            path.relative_to(staging).as_posix(): path.read_bytes()
                            for path in staging.rglob("*")
                            if path.is_file()
                        },
                    )
                    return json.dumps([{"filename": filename}]).encode()
                raise AssertionError(args)

        fake_tools = SimpleNamespace(**vars(tools))
        fake_tools.Commands = Commands
        fake_node = SimpleNamespace(**vars(node))
        fake_node.artifact_tools = lambda: fake_tools
        args = SimpleNamespace(
            source_revision=REVISION,
            candidate=candidates,
            output=self.root / "output",
            node=executable,
            npm_cli=npm,
        )
        with patch.object(registry, "load_module", side_effect=[fake_node, promotion]):
            if fail_pack:
                with self.assertRaisesRegex(ValueError, "controlled pack"):
                    registry.assemble(args)
                self.assertFalse((args.output / "assembled").exists())
                self.assertTrue(list((args.output / "candidate").glob("*.tgz")))
                return
            output = registry.assemble(args)
        manifest = json.loads((output / "manifest.json").read_text())
        self.assertEqual(len(manifest["packages"]), len(registry.PACKAGES) + 1)
        self.assertIn("install proof pending", manifest["validation"])
        for package in manifest["packages"]:
            archive = output / package["archive"]
            self.assertEqual(tools.digest(archive), package["sha256"])
            payload = registry.archive_payload(archive, node.MAX_ARCHIVE_BYTES)
            if package["name"] == node.PACKAGE:
                self.assertNotIn("phantom.node", payload)
            else:
                target = next(
                    key
                    for key, name in registry.PACKAGES.items()
                    if name == package["name"]
                )
                receipt = json.loads(payload["provenance.json"])
                self.assertEqual(receipt["target"], target)
                self.assertEqual(
                    registry.sha256(payload["phantom.node"]), receipt["native_sha256"]
                )
                self.assertEqual(
                    payload["notices/package/LICENSE"], b"original native license text"
                )
        self.assertEqual(
            sum("pack" in call for call in calls), len(registry.PACKAGES) + 1
        )
        return output


if __name__ == "__main__":
    unittest.main()
