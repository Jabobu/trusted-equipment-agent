# PRC coordinator image (linux/arm64), built offline from locked inputs.
# Build ONLY from a context staged and verified by docker/stage_prc_context.py, with the
# pinned base already loaded and the network disabled (device-setup/README.md):
#   docker build --network=none --pull=false --platform linux/arm64 -f PRC.Dockerfile -t prc-coordinator:local CONTEXT
# No step fetches anything: no apt-get update, no package index, no PyPI.
FROM ros:jazzy-ros-base@sha256:8eed0a4669bbf43ee331878a4c39bd8ebddea8e3312a58b4fae8edb14526b617
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
COPY arm64-apt.lock.json arm64-wheels.lock.json prc-requirements.lock verify_prc_image.py /tmp/stage/
COPY debs/ /tmp/stage/debs/
COPY wheels/ /tmp/stage/wheels/
COPY ros2 /src/ros2
# Exactly the locked .deb files (arm64-apt.lock.json); apt checks Depends/Pre-Depends against the
# base image's installed packages and these files only.
RUN apt-get install -y --no-install-recommends /tmp/stage/debs/*.deb \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
# Exactly the locked wheels (arm64-wheels.lock.json); iniconfig, packaging and six are the base image's.
RUN python3 -m venv --system-site-packages /opt/prc \
    && /opt/prc/bin/pip install --no-cache-dir --no-index --find-links /tmp/stage/wheels --no-deps \
       --ignore-installed --require-hashes --only-binary :all: -r /tmp/stage/prc-requirements.lock
RUN source /opt/ros/jazzy/setup.bash \
    && colcon --log-base /tmp/prc_log build --base-paths /src/ros2 --build-base /tmp/prc_build --install-base /opt/prc_ros \
    && rm -rf /tmp/prc_build /tmp/prc_log
ENV PYTHONPATH=/opt/prc_ros/prc_interfaces/lib/python3.12/site-packages:/opt/ros/jazzy/lib/python3.12/site-packages:/opt/ros/jazzy/local/lib/python3.12/dist-packages
ENV LD_LIBRARY_PATH=/opt/prc_ros/prc_interfaces/lib:/opt/ros/jazzy/lib
ENV ROS_DISTRO=jazzy RMW_IMPLEMENTATION=rmw_fastrtps_cpp FASTDDS_BUILTIN_TRANSPORTS=UDPv4
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Versions, dpkg owners, dependency closure, pip check and import locations; then drop the stage.
RUN /opt/prc/bin/python /tmp/stage/verify_prc_image.py /tmp/stage && rm -rf /tmp/stage
ENTRYPOINT ["/opt/prc/bin/python"]
