# TaintForge-Environment

## Scope

This repository owns environment reconstruction and repair. Start in
`taintforge_env/orchestrator.py`, `taintforge_env/iteration_controller.py` and
`taintforge_env/synthesis_loop.py`. It includes dependency resolution, rootfs planning,
network policies, local replay, observation and selection of child-owned files.
`afl_session.py` interprets a completion receipt when closing an iteration.
The campaign runner and VM stay in the platform.

Generate a local filesystem from the example log without executing a target.

```bash
demo="$(mktemp -d)"
python3 -B -m scripts.reconstruct_env --taint examples/mock.json --out "$demo"
python3 -B -m scripts.run_sample --help
python3 -B -m scripts.run_synthesis_loop --help
```

The log and an ELF are distinct inputs. The integration CLI validates the cold
handoff before providing the ELF and runtime inputs. Environment does not launch
the unpacker itself. The platform supplies the optional modes listed in
`tools/component.json`. A missing extension raises an explicit error.

The extra command `python3 -I -S -B tools/check.py --host` includes the prebuilt
runner tests, whose host check looks for sudo and Linux namespace, mount, tracing
and networking utilities. Run it as an ordinary user.

## Development

Use a source checkout on Linux x86-64 with Python 3.12+, Bash, coreutils,
GCC and GNU binutils. Run from this repository's root.

```bash
python3 -I -S -B tools/check.py
```

The check uses this checkout and the standard library. The test selection is
in `tools/component.json`. Use `--imports` for the short check. Additional tests
have separate host or emulator prerequisites.

## Boundary with TaintForge-IoT

The initial path history comes from [TaintForge-IoT at 4dbf0513f9d3](https://github.com/TaintForge-IoT/TaintForge-IoT/commit/4dbf0513f9d36f453d7c158b16ade14dd83c6c7a).
Filtering changes commit IDs and drops signatures. The manifest maps original
paths to their new locations. The `pinned_inputs` entries are compatibility
snapshots with one upstream owner each. Change an interface at its owner, refresh
the corresponding copy and digest together, and run the cross-repository checks.
The platform retains the original end-to-end classes from mixed test files.

Keep the general CLI, scheduling, VM, execution capsule and campaign control in
[TaintForge-IoT](https://github.com/TaintForge-IoT/TaintForge-IoT). Pin both component revisions
when integrating a release. This checkout requires no sibling repositories for
the default check.
