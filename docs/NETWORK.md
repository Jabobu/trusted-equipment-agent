# Physical Ethernet deployment

PRC command and report traffic must travel over a dedicated physical Ethernet cable between the workstation (robot controller) and the Jetson (coordinator). USB-C or SSH is for management only. No launcher guesses interfaces, changes host routes, or falls back to another NIC.

## 1. Addressing and Fast DDS profiles

Inspect existing interfaces and routes on both machines before choosing an unused point-to-point subnet:

```sh
ip -br link
ip -br address
ip route
ip route get PEER_PHYSICAL_IPV4
```

Configure a dedicated static link profile on each machine with **no gateway, no DNS, and no default route** so existing management and Internet routes are unaffected. Record the verified interface names, lowercase MAC addresses, and IPv4 addresses in your site configuration (`site.json` under `ros_link`) and deployment manifest:

```text
runtime.physical_ethernet.workstation.{interface,mac,ipv4}
runtime.physical_ethernet.jetson.{interface,mac,ipv4}
```

The checked-in Fast DDS XML profiles ([`integration/prc/fastdds.workstation.xml`](../integration/prc/fastdds.workstation.xml) and [`integration/prc/fastdds.jetson.xml`](../integration/prc/fastdds.jetson.xml)) use documentation-only addresses (`192.0.2.1` / `192.0.2.2`). Copy them outside the repository, replace the address whitelists with your actual physical link IPv4 addresses, compute their SHA-256 digests, and pin those digests in `site.json` (`ros_link.workstation_dds_profile_sha256`, `ros_link.jetson_dds_profile_sha256`) and your deployment manifest (`runtime.dds_profile_sha256`).

Both endpoints run Fast DDS UDPv4 (`RMW_IMPLEMENTATION=rmw_fastrtps_cpp`, `FASTDDS_BUILTIN_TRANSPORTS=UDPv4`) with built-in transports disabled and a single approved peer IPv4 whitelist.

## 2. Verification

Verify the source and manifest contract before deploying:

```sh
python3 -m runtime.prc.setup --source-only \
  --scene "$PRC_SCENE_DIR" \
  --manifest integration/prc/dependencies.json
```

Once configured on both hosts, verify link addressing, reachability, and pinned DDS profile digests with:

```sh
python3 -m lab.lease_acceptance --site /path/to/site.json doctor
```

Fresh cross-host ROS 2 checks must verify actual traffic over the physical Ethernet interface (including full-size command and report payloads); localhost or USB-SSH tests do not validate the physical data path.
