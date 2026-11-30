#!/usr/bin/env bash
# Equivalent workstation server invocation; choose a NEW empty evidence parent.
set -euo pipefail
scenario=${1:?normal, missed_grasp, obstructed or incomplete}
domain=${2:?ROS domain}
out=${3:?absolute existing evidence parent}
name=${4:?unique container name}
case "$scenario" in normal|missed_grasp|obstructed|incomplete) ;; *) exit 2;; esac
repo=${PRC_REPO:?Set PRC_REPO to this integration checkout}
scene=${PRC_SCENE:?Set PRC_SCENE to the approved scene checkout}
: "${PRC_CONTROLLER_IMAGE:?Set PRC_CONTROLLER_IMAGE to the reviewed PRC controller image ID}"
manifest=${PRC_MANIFEST:-$repo/integration/prc/dependencies.json}
expected_image=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["runtime"]["controller_ros_image_id"] or "")' "$manifest")
[[ "$expected_image" =~ ^sha256:[0-9a-f]{64}$ && "$PRC_CONTROLLER_IMAGE" == "$expected_image" ]] || { echo 'Controller image differs from trusted release manifest' >&2; exit 1; }
keys=$repo/.prc-local/controller
profile=$repo/integration/prc/fastdds.workstation.xml
PYTHONPATH="$repo" /usr/bin/python3 -B -m runtime.prc.setup \
 --scene "$scene" --keys "$keys" --profile "$profile" --manifest "$manifest" --physical
[[ ! -e "$out/server" ]]
docker run -d --name "$name" --pull=never --network host --gpus all --user 1000:1000 \
 --cap-drop=ALL --security-opt=no-new-privileges --read-only --pids-limit=2048 --shm-size=2g \
 --tmpfs /tmp:rw,nosuid,nodev,size=4g \
 --tmpfs /isaac-sim/kit/cache:rw,nosuid,nodev,size=2g,mode=1777 \
 --tmpfs /isaac-sim/kit/data:rw,nosuid,nodev,size=1g,mode=1777 \
 --tmpfs /isaac-sim/kit/logs:rw,nosuid,nodev,size=128m,mode=1777 \
 --mount "type=bind,src=$scene,dst=/workspace,readonly" \
 --mount "type=bind,src=$keys,dst=/run/prc-keys,readonly" \
 --mount "type=bind,src=$out,dst=/evidence" \
 --mount "type=bind,src=$profile,dst=/etc/prc/fastdds.xml,readonly" \
 --workdir /workspace --env HOME=/tmp --env PYTHONDONTWRITEBYTECODE=1 \
 --env ACCEPT_EULA=Y --env OMNI_KIT_ACCEPT_EULA=YES --env PRIVACY_CONSENT=N \
 --env XDG_CACHE_HOME=/tmp/.cache --env XDG_CONFIG_HOME=/tmp/.config --env XDG_DATA_HOME=/tmp/.local/share \
 --env ROS_DISTRO=jazzy --env RMW_IMPLEMENTATION=rmw_fastrtps_cpp \
 --env FASTDDS_BUILTIN_TRANSPORTS=UDPv4 --env FASTRTPS_DEFAULT_PROFILES_FILE=/etc/prc/fastdds.xml \
 --env "ROS_DOMAIN_ID=$domain" \
 --env "PRC_RUNTIME_IMAGE=$PRC_CONTROLLER_IMAGE" \
 --env PYTHONPATH=/opt/prc_ros/prc_interfaces/lib/python3.12/site-packages:/isaac-sim/exts/isaacsim.ros2.core/jazzy/rclpy:/workspace \
 --env LD_LIBRARY_PATH=/opt/prc_ros/prc_interfaces/lib:/isaac-sim/exts/isaacsim.ros2.core/jazzy/lib \
 --entrypoint /isaac-sim/python.sh "$PRC_CONTROLLER_IMAGE" \
 -m tools.ros2_server --authority-public-der /run/prc-keys/authority.der \
 --evidence-private-pem /run/prc-keys/evidence.pem --output /evidence/server --scenario "$scenario"
docker logs --follow --timestamps "$name" > "$out/server.log" 2>&1
