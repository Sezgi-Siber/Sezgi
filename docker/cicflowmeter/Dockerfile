# syntax=docker/dockerfile:1
FROM ubuntu:22.04 AS builder

ARG EXTRACTOR_NAME
ARG REPO_URL
ARG COMMIT_SHA

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=UTC
ENV JAVA_HOME=/usr/lib/jvm/java-8-openjdk-amd64
ENV PATH="${JAVA_HOME}/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    libpcap-dev \
    maven \
    openjdk-8-jdk \
    python3 \
    unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone "${REPO_URL}" repo && \
    cd repo && \
    git checkout "${COMMIT_SHA}"

COPY patches/apply_output_patches.py /tmp/apply_output_patches.py

WORKDIR /src/repo
RUN mvn install:install-file \
    -Dfile=jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar \
    -DgroupId=org.jnetpcap \
    -DartifactId=jnetpcap \
    -Dversion=1.4.1 \
    -Dpackaging=jar && \
    python3 /tmp/apply_output_patches.py /src/repo && \
    git diff > /tmp/applied_patches.diff && \
    chmod +x ./gradlew && \
    ./gradlew --no-daemon installDist && \
    mv build/install/CICFlowMeter /opt/cicflowmeter && \
    python3 -c "import hashlib, json, pathlib, subprocess; \
jar = next(pathlib.Path('/opt/cicflowmeter/lib').glob('CICFlowMeter*.jar')); \
patch_sha = hashlib.sha256(pathlib.Path('/tmp/apply_output_patches.py').read_bytes()).hexdigest(); \
diff_sha = hashlib.sha256(pathlib.Path('/tmp/applied_patches.diff').read_bytes()).hexdigest(); \
jar_sha = hashlib.sha256(jar.read_bytes()).hexdigest(); \
jver = subprocess.check_output(['java', '-version'], stderr=subprocess.STDOUT, text=True).splitlines()[0]; \
prov = {'extractor_name': '${EXTRACTOR_NAME}', 'repo_url': '${REPO_URL}', 'commit_sha': '${COMMIT_SHA}', 'java_version': jver, 'patch_script_sha256': patch_sha, 'applied_diff_sha256': diff_sha, 'jar_name': jar.name, 'jar_sha256': jar_sha}; \
pathlib.Path('/opt/cicflowmeter/build_provenance.json').write_text(json.dumps(prov, indent=2) + '\n')" && \
    cp /tmp/applied_patches.diff /opt/cicflowmeter/applied_patches.diff

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=UTC
ENV JAVA_HOME=/usr/lib/jvm/java-8-openjdk-amd64
ENV PATH="${JAVA_HOME}/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    openjdk-8-jre-headless \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/cicflowmeter /CICFlowMeter
COPY entrypoint.sh /CICFlowMeter/entrypoint.sh
RUN sed -i 's/\r$//' /CICFlowMeter/entrypoint.sh && \
    chmod +x /CICFlowMeter/entrypoint.sh /CICFlowMeter/bin/cfm && \
    ln -sf /usr/lib/x86_64-linux-gnu/libpcap.so.0.8 /usr/lib/x86_64-linux-gnu/libpcap.so && \
    ln -sf /usr/lib/x86_64-linux-gnu/libpcap.so.0.8 /usr/lib/x86_64-linux-gnu/libpcap.so.1 && \
    echo /CICFlowMeter/lib/native > /etc/ld.so.conf.d/cicflowmeter.conf && \
    ldconfig

WORKDIR /CICFlowMeter
ENTRYPOINT ["/CICFlowMeter/entrypoint.sh"]
