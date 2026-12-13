# CICFlowMeter Patches (Identical for Extractors A and B)

All patches applied during Docker image builds live in this directory and are applied identically to both Extractor A (`ahlashkari/CICFlowMeter` @ `9d91f721`) and Extractor B (`GintsEngelen/CICFlowMeter` @ `acf4e47c`).

## `apply_output_patches.py`

1. **`build.gradle` (build-only):** Normalizes the `jnetpcap` Gradle coordinate to `org.jnetpcap:jnetpcap:1.4.1`, installed into the container's local Maven repository from each commit's bundled `jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar`.
2. **`FlowFeature.java` (output-header-only):** Appends `,Start Epoch Us,End Epoch Us` to `FlowFeature.getHeader()`.
3. **`BasicFlow.java` (output-serialization-only):** Appends `flowStartTime` and `flowLastSeen` (raw UTC epoch microseconds from the PCAP capture header) after `getLabel()` in `dumpFlowBasedFeaturesEx()`. This prevents host-timezone drift without modifying any flow or feature computation.
4. **`Cmd.java` (CLI-argument-only):** Accepts optional CLI arguments `args[2]` (`flowTimeout` in µs, default `120000000`) and `args[3]` (`activityTimeout` in µs, default `5000000`).

During every Docker build, the exact `git diff` is saved inside the image at `/CICFlowMeter/applied_patches.diff` alongside `/CICFlowMeter/build_provenance.json` (commit SHA, patch SHA-256, Java version, and built JAR SHA-256).
