# Protected robot controller

The [source manifest](../../integration/prc/dependencies.json) pins the published scene at `def2dfcffed402d544969be35442a4e795e08523` and selects the v3 lease binding. The coordinator transports signed commands over Fast DDS and the workstation calls `verification.verify_leased_pair` for each operation. The site supplies its commissioned controller and command keys, measurements and policy. [Rental architecture](../../docs/ARCHITECTURE.md)

## Scene-dependent host checks

With the root test environment active, acquire a clean copy of the [controller scene](https://github.com/Jabobu/protected-robot-controller-sim) at the pinned commit. Use the public, uncommissioned source manifest for the synthetic test suite. The tests supply disposable keys and use the example DDS profile.

```sh
export PRC_SCENE_DIR=/absolute/path/to/pinned-scene
export PRC_TEST_MANIFEST="$PWD/integration/prc/dependencies.json"
python -B -m runtime.prc.setup --scene "$PRC_SCENE_DIR" --manifest "$PRC_TEST_MANIFEST" --source-only
scripts/validate_prc.sh
```

For physical dispatch, `deployment-final.json` supplies the independently commissioned site identity and network pins. The workstation also supplies `policy.json`, `runtime-normal.json` and its Fast DDS profile. [Hardware setup and acquisition pins](../../device-setup/README.md)
