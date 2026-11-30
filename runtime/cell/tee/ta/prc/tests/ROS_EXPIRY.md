# ROS expiry probe

`python -m runtime.cell.tee.ta.prc.tests.ros_expiry_probe` sends an expired command through the scene ROS service using a controlled clock, disposable signing key and synthetic backend, followed by a fresh positive control. It does not call the TA or establish Isaac or physical-hardware behavior. Run it only with a pinned PRC scene, matching ROS interface image and an isolated DDS domain.
