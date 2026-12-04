(function () {
  'use strict';

  /* ========================================================================
     1. AUTHENTIC NIDS INFRASTRUCTURE DATA, INTRUSION SCENARIOS & SHAP
     ======================================================================== */
  const NETWORK_NODES = {
    wan: {
      id: 'WAN-Edge-01',
      label: 'PERIMETER EDGE',
      cidr: '198.51.100.0/24',
      role: 'Dual-chassis border router terminating external ISP uplinks and routing raw frames across the optical SPAN bridge.',
      proto: 'TCP 72% / UDP 21%',
      pps: '248.6 kpps',
      status: 'Ingress Active',
      statusColor: 'var(--accent-blue)',
      pos: [-7.4, 0, 12.0],
      height: 3.1
    },
    tap: {
      id: 'Optical-SPAN-Tap',
      label: 'OPTICAL TAP',
      cidr: '10.24.0.10/32',
      role: 'Out-of-band passive fiber splitter extracting 64-byte L2–L4 headers with 0.0ms inline production latency.',
      proto: '64B Header Mirror',
      pps: '248.6 kpps',
      status: 'SPAN Active',
      statusColor: 'var(--status-safe)',
      pos: [-3.2, 0, 7.0],
      height: 2.2
    },
    core: {
      id: 'Core-NIDS-Engine',
      label: 'INTELLIGENCE CORE',
      cidr: '10.24.0.1/24',
      role: 'Central hybrid ML inference tower (Random Forest + XGBoost + LSTM + Transformer) computing live SHAP feature attributions.',
      proto: '41-Feature Vectors',
      pps: '214.8 kpps',
      status: 'Inference Healthy',
      statusColor: 'var(--status-safe)',
      pos: [1.6, 0, 0.0],
      height: 4.4
    },
    app: {
      id: 'App-Gateway-02',
      label: 'WEB CLUSTER',
      cidr: '10.24.12.0/24',
      role: 'Public-facing reverse-proxy and API server cluster protected by real-time SYN-backlog anomaly thresholds.',
      proto: 'HTTPS 88% / TCP 12%',
      pps: '94.2 kpps',
      status: 'Monitored',
      statusColor: 'var(--status-safe)',
      pos: [-6.8, 0, 2.2],
      height: 2.7
    },
    auth: {
      id: 'Auth-Directory-DB',
      label: 'IDENTITY VAULT',
      cidr: '10.24.20.0/24',
      role: 'Federated SSO identity server and SSH bastion rack continuously audited for brute-force & R2L intrusion bursts.',
      proto: 'LDAPS 64% / SSH 36%',
      pps: '31.4 kpps',
      status: 'Monitored',
      statusColor: 'var(--status-safe)',
      pos: [7.2, 0, 4.6],
      height: 2.9
    },
    hpc: {
      id: 'Subnets-HPC-A',
      label: 'COMPUTE RACK',
      cidr: '10.24.64.0/20',
      role: 'High-density compute rack executing academic research workloads; isolated against stealth lateral port sweeps.',
      proto: 'TCP 61% / RDMA 39%',
      pps: '112.0 kpps',
      status: 'Verified Baseline',
      statusColor: 'var(--status-safe)',
      pos: [7.6, 0, -5.8],
      height: 3.4
    },
    vault: {
      id: 'Storage-Vault-01',
      label: 'DATA VAULT',
      cidr: '10.24.80.0/24',
      role: 'Encrypted dataset storage array receiving scheduled TLS 1.3 baseline replication from Subnets-HPC-A.',
      proto: 'TLS 1.3 (99%)',
      pps: '68.5 kpps',
      status: 'Verified Baseline',
      statusColor: 'var(--status-safe)',
      pos: [-5.2, 0, -7.2],
      height: 2.6
    },
    soc: {
      id: 'SOC-Relay',
      label: 'SOC TELEMETRY',
      cidr: '10.24.99.0/28',
      role: 'Alert broker streaming prioritized severity_weight * confidence verdicts and SHAP bars to the operator console.',
      proto: 'gRPC / Syslog-TLS',
      pps: '4.2 kpps',
      status: 'Console Synced',
      statusColor: 'var(--accent-blue)',
      pos: [2.2, 0, -9.8],
      height: 2.4
    }
  };

  const ATTACK_SCENARIOS = {
    syn: {
      id: 'ALT-9402',
      badge: 'ALT-9402 // DoS: SYN Flood',
      conduitIndex: 1, // wan -> app
      targetNode: 'app',
      conduitLabel: 'WAN-Edge-01 → App-Gateway-02',
      metric: 'syn_ack_ratio: 0.98 (Half-Open Burst)',
      shapHeights: [0.95, 0.78, 0.56, 0.34, 0.22],
      shapDrivers: [
        { label: 'syn_ack_ratio', val: '+0.44 SHAP', pct: 95, cls: 'alert' },
        { label: 'dst_host_srv_count', val: '+0.31 SHAP', pct: 76, cls: 'alert' },
        { label: 'serror_rate', val: '+0.18 SHAP', pct: 52, cls: 'alert' }
      ],
      ensembleScores: [
        { label: 'P(DoS // SYN Flood)', val: '0.994', pct: 99, cls: 'alert' },
        { label: 'P(Probe // Port Scan)', val: '0.004', pct: 4, cls: '' },
        { label: 'P(Normal Baseline)', val: '0.002', pct: 2, cls: 'safe' }
      ]
    },
    probe: {
      id: 'ALT-9408',
      badge: 'ALT-9408 // Probe: Stealth Port Scan',
      conduitIndex: 2, // wan -> hpc
      targetNode: 'hpc',
      conduitLabel: 'WAN-Edge-01 → Subnets-HPC-A',
      metric: 'dst_host_srv_count: 255 (Sequential Sweep)',
      shapHeights: [0.91, 0.70, 0.48, 0.38, 0.19],
      shapDrivers: [
        { label: 'dst_host_srv_count', val: '+0.39 SHAP', pct: 91, cls: 'alert' },
        { label: 'duration (0.001s)', val: '+0.27 SHAP', pct: 68, cls: 'alert' },
        { label: 'protocol_type (TCP-SYN)', val: '+0.16 SHAP', pct: 46, cls: '' }
      ],
      ensembleScores: [
        { label: 'P(Probe // Port Scan)', val: '0.962', pct: 96, cls: 'alert' },
        { label: 'P(DoS // SYN Flood)', val: '0.021', pct: 6, cls: '' },
        { label: 'P(Normal Baseline)', val: '0.017', pct: 4, cls: 'safe' }
      ]
    },
    ssh: {
      id: 'ALT-9415',
      badge: 'ALT-9415 // R2L: SSH Brute-Force',
      conduitIndex: 3, // wan -> auth
      targetNode: 'auth',
      conduitLabel: 'WAN-Edge-01 → Auth-Directory-DB',
      metric: 'serror_rate: 0.89 (420 Auth Retries/min)',
      shapHeights: [0.88, 0.74, 0.44, 0.58, 0.27],
      shapDrivers: [
        { label: 'serror_rate', val: '+0.36 SHAP', pct: 88, cls: 'alert' },
        { label: 'src_bytes (412B)', val: '+0.29 SHAP', pct: 72, cls: 'alert' },
        { label: 'syn_ack_ratio', val: '+0.14 SHAP', pct: 41, cls: '' }
      ],
      ensembleScores: [
        { label: 'P(R2L // SSH Brute-Force)', val: '0.981', pct: 98, cls: 'alert' },
        { label: 'P(Probe // Port Scan)', val: '0.011', pct: 4, cls: '' },
        { label: 'P(Normal Baseline)', val: '0.008', pct: 3, cls: 'safe' }
      ]
    }
  };

  const FLOW_DRAWER_DATA = {
    'ALT-9402': {
      title: 'DoS: TCP SYN Flood (WAN-Edge-01 → App-Gateway-02)',
      desc: 'Hybrid ensemble flagged 14,820 half-open SYN frames/sec with zero completing 3-way handshakes.',
      bars: ATTACK_SCENARIOS.syn.shapDrivers
    },
    'ALT-9408': {
      title: 'Probe: Stealth Port Scan (WAN-Edge-01 → Subnets-HPC-A)',
      desc: 'Sequential TCP SYN probes enumerated 1,024 destination ports within a 1.8-second sliding window.',
      bars: ATTACK_SCENARIOS.probe.shapDrivers
    },
    'ALT-9415': {
      title: 'R2L: SSH Brute-Force (WAN-Edge-01 → Auth-Directory-DB)',
      desc: 'Repeated authentication handshakes terminated immediately after key exchange failure on port 22.',
      bars: ATTACK_SCENARIOS.ssh.shapDrivers
    },
    'FLW-9380': {
      title: 'Normal Baseline (Subnets-HPC-A → Storage-Vault-01)',
      desc: 'Authorized scheduled TLS 1.3 dataset replication matching institutional inter-arrival baseline.',
      bars: [
        { label: 'src_bytes (48.2 KB)', val: '-0.48 Risk', pct: 86, cls: 'safe' },
        { label: 'syn_ack_ratio (0.50)', val: '-0.31 Risk', pct: 64, cls: 'safe' },
        { label: 'serror_rate (0.00)', val: '-0.19 Risk', pct: 42, cls: 'safe' }
      ]
    }
  };

  /* ========================================================================
     2. 7-CHAPTER SPATIAL JOURNEY STATE
     ======================================================================== */
  const prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const state = {
    scrollT: 0,
    savedScrollY: 0,
    activeScene: 0,
    activeScenario: 'syn',
    activeMlStage: 0,
    hoveredNode: null,
    selectedNode: 'core',
    loginActive: false,
    loginBoost: 0,
    mouseX: 0,
    mouseY: 0,
    lookAt: { x: 1.0, y: 1.6, z: 2.0 },
    rafId: null
  };

  const SCENE_META = [
    { zone: '01 // DIGITAL NETWORK',     status: 'PERIMETER ONLINE',   pulse: '' },
    { zone: '02 // SERVER CLUSTERS',     status: '8 RACKS LINKED',     pulse: '' },
    { zone: '03 // LIVE DATA STREAMS',   status: '248.6 KPPS MIRROR',  pulse: '' },
    { zone: '04 // SUSPICIOUS ACTIVITY', status: 'ANOMALY VECTOR',     pulse: 'alert' },
    { zone: '05 // NIDS MONITORING',     status: 'OUT-OF-BAND ISOL.',  pulse: 'alert' },
    { zone: '06 // SHAP ML ANALYSIS',    status: '41-FEATURE TENSOR',  pulse: 'ml' },
    { zone: '07 // PLATFORM CONSOLE',    status: 'READY TO LAUNCH',    pulse: '' }
  ];

  const stageEl = document.getElementById('spatial-stage');
  const hoverTag = document.getElementById('node-hover-tag');

  /* ========================================================================
     3. BRAND-NEW 3D SERVER METROPOLIS & PACKET OBSERVATORY (THREE.JS)
     ======================================================================== */
  function bootSpatialWorld() {
    if (typeof THREE !== 'undefined') {
      try {
        const testCanvas = document.createElement('canvas');
        if (testCanvas.getContext('webgl') || testCanvas.getContext('experimental-webgl')) {
          initThreeCyberWorld();
          return;
        }
      } catch (err) {
        // Fallback to 3D-projected 2D Canvas renderer
      }
    }
    initCanvas2DFallback();
  }

  function initThreeCyberWorld() {
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0xf9f9ff, 0.0155);

    const camera = new THREE.PerspectiveCamera(42, window.innerWidth / window.innerHeight, 0.1, 180);
    camera.position.set(-7.6, 6.2, 24.5);

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: 'high-performance'
    });
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    stageEl.appendChild(renderer.domElement);

    /* --- ARCHITECTURAL STUDIO LIGHTING & DEPTH SHADOWS --- */
    const hemiLight = new THREE.HemisphereLight(0xffffff, 0xcbd5e1, 1.05);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xffffff, 0.82);
    keyLight.position.set(16, 28, 18);
    keyLight.castShadow = true;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.near = 2;
    keyLight.shadow.camera.far = 85;
    const dShadow = 22;
    keyLight.shadow.camera.left = -dShadow;
    keyLight.shadow.camera.right = dShadow;
    keyLight.shadow.camera.top = dShadow;
    keyLight.shadow.camera.bottom = -dShadow;
    keyLight.shadow.bias = -0.0005;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.45);
    rimLight.position.set(-18, 10, -20);
    scene.add(rimLight);

    /* --- 7-STAGE CINEMATIC CAMERA SPLINE --- */
    const cameraSpline = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-7.6, 6.2, 24.5),   // 01 Hero: Panorama of full server campus + Core spire
      new THREE.Vector3(-9.2, 4.6, 14.2),   // 02 Infrastructure: Moving past WAN-Edge & Optical-Tap racks
      new THREE.Vector3(-3.8, 4.0, 11.2),   // 03 Live Data: Close along fiber bridges & traveling photon packets
      new THREE.Vector3(-2.4, 6.8, 15.8),   // 04 Suspicious Activity: Elevated framing across all 3 threat targets
      new THREE.Vector3(4.2, 3.8, 8.0),     // 05 NIDS Detection: Orbiting Core-NIDS-Engine containment spire
      new THREE.Vector3(5.4, 3.6, -4.6),    // 06 SHAP Analysis: Inside 3D Tensor Slates & dynamic SHAP bar matrix
      new THREE.Vector3(-1.0, 9.6, 16.5)    // 07 Platform & Dashboard Reveal: Command overlook of unified topology
    ]);

    const lookAtSpline = new THREE.CatmullRomCurve3([
      new THREE.Vector3(1.2, 1.5, 0.8),     // 01 Looking across perimeter toward Core spire
      new THREE.Vector3(-1.0, 1.4, 2.8),    // 02 Focused on server racks & bridge links
      new THREE.Vector3(1.4, 1.3, 0.4),     // 03 Following packet streams into Core-NIDS
      new THREE.Vector3(0.8, 1.2, 0.6),     // 04 Full visibility of App, Auth & HPC attack lanes
      new THREE.Vector3(1.6, 2.1, 0.0),     // 05 Centered on NIDS Core telemetry rings
      new THREE.Vector3(1.6, 2.0, -11.5),   // 06 Looking into 3D SHAP tensor columns
      new THREE.Vector3(1.0, 1.2, -1.5)     // 07 High architectural overview
    ]);

    /* --- ARCHITECTURAL GROUND PLANE & PRECISION TELEMETRY GRID --- */
    const floorMat = new THREE.MeshStandardMaterial({
      color: 0xf4f7fc,
      roughness: 0.92,
      metalness: 0.04
    });
    const floor = new THREE.Mesh(new THREE.PlaneGeometry(140, 140), floorMat);
    floor.rotation.x = -Math.PI / 2;
    floor.position.y = -0.02;
    floor.receiveShadow = true;
    scene.add(floor);

    const gridMajor = new THREE.GridHelper(90, 45, 0xcbd5e1, 0xe2e8f0);
    gridMajor.position.y = 0.005;
    gridMajor.material.transparent = true;
    gridMajor.material.opacity = 0.65;
    scene.add(gridMajor);

    // Subtle concentric range rings engraved on the floor around Core-NIDS-Engine
    [4.2, 8.6, 13.5, 19.0].forEach((radius, idx) => {
      const ringGeo = new THREE.RingGeometry(radius - 0.035, radius + 0.035, 96);
      const ringMat = new THREE.MeshBasicMaterial({
        color: idx % 2 === 0 ? 0x94a3b8 : 0x38bdf8,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: idx % 2 === 0 ? 0.34 : 0.28
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = -Math.PI / 2;
      ring.position.set(1.6, 0.015, 0.0);
      scene.add(ring);
    });

    /* --- OUTER SKYLINE: 56 ARCHITECTURAL PERIMETER SERVER MONOLITHS --- */
    const skylineMat = new THREE.MeshStandardMaterial({
      color: 0xe6ecf5,
      roughness: 0.55,
      metalness: 0.1
    });
    const skylineEdgeMat = new THREE.MeshBasicMaterial({
      color: 0xcbd5e1,
      wireframe: true,
      transparent: true,
      opacity: 0.35
    });
    const skyPositions = [];
    for (let i = 0; i < 56; i++) {
      const angle = (i / 56) * Math.PI * 2;
      const dist = 20 + (i % 4) * 4.2;
      const sx = 1.6 + Math.cos(angle) * dist;
      const sz = Math.sin(angle) * dist - 2.0;
      // Keep direct Hero camera corridor clear
      if (sz > 15 && sx < -2 && sx > -13) continue;
      const h = 1.8 + ((i * 37) % 10) * 0.48;
      skyPositions.push({ x: sx, z: sz, h, w: 0.95 + (i % 3) * 0.35 });
    }
    const skyGeo = new THREE.BoxGeometry(1, 1, 1);
    const skyMesh = new THREE.InstancedMesh(skyGeo, skylineMat, skyPositions.length);
    const skyDummy = new THREE.Object3D();
    skyPositions.forEach((p, idx) => {
      skyDummy.position.set(p.x, p.h * 0.5, p.z);
      skyDummy.scale.set(p.w, p.h, p.w);
      skyDummy.updateMatrix();
      skyMesh.setMatrixAt(idx, skyDummy.matrix);
    });
    skyMesh.receiveShadow = true;
    scene.add(skyMesh);

    /* --- FLOATING AMBIENT TELEMETRY DATA NODES (SUBTLE DEPTH PARTICLES) --- */
    const dustCount = 260;
    const dustGeo = new THREE.BoxGeometry(0.06, 0.06, 0.06);
    const dustMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 });
    const dustMesh = new THREE.InstancedMesh(dustGeo, dustMat, dustCount);
    const dustBase = [];
    for (let i = 0; i < dustCount; i++) {
      const x = (Math.random() - 0.5) * 38;
      const y = 0.8 + Math.random() * 7.5;
      const z = (Math.random() - 0.5) * 42;
      dustBase.push({ x, y, z, phase: Math.random() * Math.PI * 2, speed: 0.4 + Math.random() * 0.6 });
      skyDummy.position.set(x, y, z);
      skyDummy.scale.set(1, 1, 1);
      skyDummy.updateMatrix();
      dustMesh.setMatrixAt(i, skyDummy.matrix);
    }
    scene.add(dustMesh);

    /* --- 8 DETAILED 3D SERVER STRUCTURES & CORE INTELLIGENCE TOWER --- */
    const nodeObjects = {};
    const raycastTargets = [];

    const navyMat = new THREE.MeshStandardMaterial({ color: 0x0f2540, roughness: 0.36, metalness: 0.22 });
    const rackShellMat = new THREE.MeshStandardMaterial({ color: 0x1e3a5f, roughness: 0.35, metalness: 0.24 });
    const slateSteelMat = new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.38, metalness: 0.25 });
    const plinthMat = new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.65, metalness: 0.06 });

    function buildServerRackTower(key, info) {
      const group = new THREE.Group();
      group.position.set(info.pos[0], 0, info.pos[2]);

      const h = info.height;
      const isCore = key === 'core';

      // Precision circular stepped architectural plinth (zero faceted shadow acne)
      const plinth = new THREE.Mesh(
        new THREE.CylinderGeometry(isCore ? 2.15 : 1.18, isCore ? 2.38 : 1.34, 0.22, 36),
        plinthMat
      );
      plinth.position.y = 0.11;
      plinth.receiveShadow = true;
      group.add(plinth);

      // Luminous base trim ring
      const baseGlowMat = new THREE.MeshBasicMaterial({
        color: isCore ? 0x38bdf8 : 0x1d4ed8,
        transparent: true,
        opacity: 0.78
      });
      const baseRing = new THREE.Mesh(
        new THREE.RingGeometry(isCore ? 2.24 : 1.22, isCore ? 2.34 : 1.30, 48),
        baseGlowMat
      );
      baseRing.rotation.x = -Math.PI / 2;
      baseRing.position.y = 0.225;
      group.add(baseRing);

      if (isCore) {
        // CENTRAL NIDS MONITORING SPIRE: Circular base + 4 Structural Struts + Lattice Crystal + 3 Gimbal Rings
        const lowerChassis = new THREE.Mesh(new THREE.CylinderGeometry(1.12, 1.32, 0.95, 32), navyMat);
        lowerChassis.position.y = 0.70;
        lowerChassis.castShadow = true;
        group.add(lowerChassis);

        // 4 sleek vertical architectural frame pillars framing the inspection core
        for (let p = 0; p < 4; p++) {
          const ang = (p / 4) * Math.PI * 2 + Math.PI / 4;
          const pillar = new THREE.Mesh(new THREE.BoxGeometry(0.11, 2.75, 0.11), rackShellMat);
          pillar.position.set(Math.cos(ang) * 1.02, 2.48, Math.sin(ang) * 1.02);
          group.add(pillar);
        }

        const topCap = new THREE.Mesh(new THREE.CylinderGeometry(1.16, 1.02, 0.30, 32), navyMat);
        topCap.position.y = 3.96;
        topCap.castShadow = true;
        group.add(topCap);

        const coreCrystalMat = new THREE.MeshStandardMaterial({
          color: 0x1d4ed8,
          emissive: 0x1d4ed8,
          emissiveIntensity: 0.38,
          roughness: 0.22,
          metalness: 0.28
        });
        const coreCrystal = new THREE.Mesh(new THREE.IcosahedronGeometry(0.64, 1), coreCrystalMat);
        coreCrystal.position.y = 2.52;
        coreCrystal.add(new THREE.Mesh(
          new THREE.IcosahedronGeometry(0.74, 1),
          new THREE.MeshBasicMaterial({ color: 0x38bdf8, wireframe: true, transparent: true, opacity: 0.45 })
        ));
        group.add(coreCrystal);

        const g1 = new THREE.Mesh(
          new THREE.TorusGeometry(1.62, 0.032, 14, 72),
          new THREE.MeshBasicMaterial({ color: 0x0f2540, transparent: true, opacity: 0.75 })
        );
        g1.position.y = 2.52;
        g1.rotation.x = Math.PI / 3;

        const g2 = new THREE.Mesh(
          new THREE.TorusGeometry(1.94, 0.025, 14, 72),
          new THREE.MeshBasicMaterial({ color: 0x1d4ed8, transparent: true, opacity: 0.65 })
        );
        g2.position.y = 2.52;
        g2.rotation.y = Math.PI / 4;

        const g3 = new THREE.Mesh(
          new THREE.TorusGeometry(2.26, 0.018, 14, 84),
          new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.58 })
        );
        g3.position.y = 2.52;
        g3.rotation.x = -Math.PI / 2.4;

        group.add(g1, g2, g3);

        const hitBox = new THREE.Mesh(
          new THREE.CylinderGeometry(1.8, 1.8, 4.4, 12),
          new THREE.MeshBasicMaterial({ visible: false })
        );
        hitBox.position.y = 2.2;
        hitBox.userData = { nodeKey: key };
        group.add(hitBox);
        raycastTargets.push(hitBox);

        nodeObjects[key] = {
          group,
          beaconMat: baseGlowMat,
          accentMat: coreCrystalMat,
          coreCrystal,
          gimbals: [g1, g2, g3],
          shieldDome: null
        };
      } else {
        // RAZOR-SHARP MULTI-BLADE SERVER RACK CHASSIS (ZERO SHADOW ACNE)
        const bodyGeo = new THREE.BoxGeometry(1.12, h, 1.12);
        const bodyMat = navyMat.clone();
        const chassis = new THREE.Mesh(bodyGeo, bodyMat);
        chassis.position.y = 0.22 + h * 0.5;
        chassis.castShadow = true;
        group.add(chassis);

        // Crisp architectural wireframe edge cage cleanly outlining the rack
        const edgeMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.55 });
        const edgeCage = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(1.20, h + 0.04, 1.20)), edgeMat);
        edgeCage.position.y = 0.22 + h * 0.5;
        group.add(edgeCage);

        // Precision recessed blade LED bars (clean offset past chassis face, no coplanar z-fighting)
        const bladeCount = Math.max(4, Math.floor(h / 0.48));
        const accentMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.92 });
        for (let b = 0; b < bladeCount; b++) {
          const strip = new THREE.Mesh(new THREE.BoxGeometry(1.16, 0.05, 1.16), accentMat);
          strip.position.y = 0.44 + b * ((h - 0.42) / bladeCount);
          group.add(strip);
        }

        // Top optical transceiver cap + halo ring
        const crown = new THREE.Mesh(new THREE.BoxGeometry(0.68, 0.16, 0.68), slateSteelMat);
        crown.position.y = 0.22 + h + 0.08;
        group.add(crown);

        // Isolation Shield Dome (elevated crimson wireframe containment dome when attacked)
        const domeMat = new THREE.MeshBasicMaterial({
          color: 0xdc2626,
          wireframe: true,
          transparent: true,
          opacity: 0.0
        });
        const dome = new THREE.Mesh(new THREE.SphereGeometry(1.55, 18, 12, 0, Math.PI * 2, 0, Math.PI * 0.65), domeMat);
        dome.position.y = 0.2;
        group.add(dome);

        const hitBox = new THREE.Mesh(
          new THREE.BoxGeometry(1.6, h + 0.6, 1.6),
          new THREE.MeshBasicMaterial({ visible: false })
        );
        hitBox.position.y = 0.22 + h * 0.5;
        hitBox.userData = { nodeKey: key };
        group.add(hitBox);
        raycastTargets.push(hitBox);

        nodeObjects[key] = {
          group,
          bodyMat,
          beaconMat: baseGlowMat,
          accentMat,
          edgeMat,
          shieldDomeMat: domeMat,
          shieldDome: dome
        };
      }

      scene.add(group);
    }

    Object.keys(NETWORK_NODES).forEach((k) => buildServerRackTower(k, NETWORK_NODES[k]));

    /* --- CUSTOM GLSL FIBER-OPTIC PATHWAYS & ELEVATED NETWORK BRIDGES --- */
    const sharedUniforms = {
      uTime: { value: 0 },
      uThreatMix: { value: 0 },
      uSpeedBoost: { value: 1.0 }
    };

    const ROUTES = [
      { from: 'wan',  to: 'tap',   arcY: 1.65, radius: 0.055 }, // 0: Perimeter ingress into Optical TAP
      { from: 'wan',  to: 'app',   arcY: 1.15, radius: 0.052 }, // 1: SYN Flood vector
      { from: 'wan',  to: 'hpc',   arcY: 2.35, radius: 0.052 }, // 2: Port Scan vector
      { from: 'wan',  to: 'auth',  arcY: 1.85, radius: 0.052 }, // 3: SSH Brute-Force vector
      { from: 'tap',  to: 'core',  arcY: 1.95, radius: 0.062 }, // 4: Out-of-band 64B header mirror bus
      { from: 'core', to: 'hpc',   arcY: 1.50, radius: 0.048 }, // 5
      { from: 'core', to: 'auth',  arcY: 1.50, radius: 0.048 }, // 6
      { from: 'hpc',  to: 'vault', arcY: 1.15, radius: 0.048 }, // 7: Normal baseline replication
      { from: 'core', to: 'soc',   arcY: 1.65, radius: 0.052 }, // 8: Alert telemetry dispatch
      { from: 'app',  to: 'vault', arcY: 0.95, radius: 0.044 }  // 9
    ];

    const conduits = ROUTES.map((rt) => {
      const pA = new THREE.Vector3(NETWORK_NODES[rt.from].pos[0], 0.9, NETWORK_NODES[rt.from].pos[2]);
      const pB = new THREE.Vector3(NETWORK_NODES[rt.to].pos[0], 0.9, NETWORK_NODES[rt.to].pos[2]);
      const mid = new THREE.Vector3().addVectors(pA, pB).multiplyScalar(0.5);
      mid.y = rt.arcY;
      const curve = new THREE.CatmullRomCurve3([pA, mid, pB]);

      // Architectural translucent outer conduit sleeve
      const sleeveGeo = new THREE.TubeGeometry(curve, 52, rt.radius * 1.9, 8, false);
      const sleeveMat = new THREE.MeshBasicMaterial({
        color: 0xcbd5e1,
        transparent: true,
        opacity: 0.34,
        wireframe: false
      });
      scene.add(new THREE.Mesh(sleeveGeo, sleeveMat));

      // Inner GLSL animated fiber signal rail
      const railGeo = new THREE.TubeGeometry(curve, 52, rt.radius, 8, false);
      const railMat = new THREE.ShaderMaterial({
        transparent: true,
        uniforms: {
          uTime: sharedUniforms.uTime,
          uThreatMix: sharedUniforms.uThreatMix,
          uSpeedBoost: sharedUniforms.uSpeedBoost,
          uIsThreat: { value: 0.0 },
          uHighlight: { value: 0.0 },
          uBaseColor: { value: new THREE.Color(0x94a3b8) },
          uPacketColor: { value: new THREE.Color(0x1d4ed8) },
          uCyanColor: { value: new THREE.Color(0x38bdf8) },
          uThreatColor: { value: new THREE.Color(0xdc2626) }
        },
        vertexShader: `
          varying vec2 vUv;
          void main() {
            vUv = uv;
            gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
          }
        `,
        fragmentShader: `
          uniform float uTime;
          uniform float uThreatMix;
          uniform float uSpeedBoost;
          uniform float uIsThreat;
          uniform float uHighlight;
          uniform vec3 uBaseColor;
          uniform vec3 uPacketColor;
          uniform vec3 uCyanColor;
          uniform vec3 uThreatColor;
          varying vec2 vUv;

          void main() {
            float speed = (uIsThreat > 0.5 && uThreatMix > 0.25) ? 1.65 : 0.62;
            float flow = fract(vUv.x * 4.0 - uTime * speed * uSpeedBoost);
            float pulse = smoothstep(0.66, 0.94, flow) * (1.0 - smoothstep(0.94, 1.0, flow));

            vec3 healthyCol = mix(uPacketColor, uCyanColor, 0.45);
            vec3 activeCol = mix(healthyCol, uThreatColor, uIsThreat * uThreatMix);
            vec3 wireCol = mix(uBaseColor, activeCol, 0.32 + 0.48 * uHighlight + 0.45 * uIsThreat * uThreatMix);
            vec3 finalCol = mix(wireCol, activeCol, pulse);
            float alpha = 0.42 + 0.28 * uHighlight + 0.58 * pulse;

            gl_FragColor = vec4(finalCol, alpha);
          }
        `
      });
      const mesh = new THREE.Mesh(railGeo, railMat);
      scene.add(mesh);

      return { mesh, curve, nodes: [rt.from, rt.to] };
    });

    /* --- 140 INSTANCED DIRECTIONAL DATA PACKET CAPSULES ON NETWORK ROUTES --- */
    const PACKETS_PER_ROUTE = 14;
    const totalPackets = conduits.length * PACKETS_PER_ROUTE;
    const pktGeo = new THREE.BoxGeometry(0.11, 0.11, 0.32);
    const pktMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
    const pktMesh = new THREE.InstancedMesh(pktGeo, pktMat, totalPackets);
    pktMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);

    const pktData = [];
    for (let r = 0; r < conduits.length; r++) {
      for (let p = 0; p < PACKETS_PER_ROUTE; p++) {
        pktData.push({
          routeIdx: r,
          offset: p / PACKETS_PER_ROUTE,
          speed: 0.16 + (p % 3) * 0.035
        });
      }
    }
    scene.add(pktMesh);

    const cHealthyBlue = new THREE.Color(0x1d4ed8);
    const cHealthyCyan = new THREE.Color(0x38bdf8);
    const cThreatRed = new THREE.Color(0xdc2626);
    const tempPktObj = new THREE.Object3D();
    const tempPos = new THREE.Vector3();
    const tempLook = new THREE.Vector3();

    /* --- NIDS VOLUMETRIC MONITORING SCANNER PLANE (SCENE 04–05) --- */
    const scanGeo = new THREE.PlaneGeometry(18, 6.2);
    const scanMat = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      side: THREE.DoubleSide,
      uniforms: {
        uActive: { value: 0.0 },
        uColorCyan: { value: new THREE.Color(0x38bdf8) },
        uColorAlert: { value: new THREE.Color(0xdc2626) }
      },
      vertexShader: `
        varying vec2 vUv;
        void main() {
          vUv = uv;
          gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
        }
      `,
      fragmentShader: `
        uniform float uActive;
        uniform vec3 uColorCyan;
        uniform vec3 uColorAlert;
        varying vec2 vUv;
        void main() {
          float edgeX = smoothstep(0.0, 0.12, vUv.x) * smoothstep(1.0, 0.88, vUv.x);
          float edgeY = smoothstep(0.0, 0.15, vUv.y) * smoothstep(1.0, 0.85, vUv.y);
          float grid = step(0.95, fract(vUv.x * 28.0)) + step(0.94, fract(vUv.y * 10.0));
          float beam = exp(-pow((vUv.x - 0.5) * 6.0, 2.0));
          vec3 col = mix(uColorCyan, uColorAlert, beam * 0.55);
          float alpha = uActive * edgeX * edgeY * (0.07 + 0.16 * clamp(grid, 0.0, 1.0) + 0.12 * beam);
          gl_FragColor = vec4(col, alpha);
        }
      `
    });
    const scanPlane = new THREE.Mesh(scanGeo, scanMat);
    scanPlane.position.set(0, 2.8, 2.5);
    scene.add(scanPlane);

    /* --- INTELLIGENT ANALYSIS: 4 FROSTED SLATES + 3D SHAP ATTRIBUTION BARS (z = -9..-16) --- */
    const mlGroup = new THREE.Group();
    mlGroup.position.set(1.6, 0.0, -11.5);
    scene.add(mlGroup);

    const mlSlates = [];
    for (let i = 0; i < 4; i++) {
      const sGeo = new THREE.BoxGeometry(4.4, 2.7, 0.07);
      const sMat = new THREE.MeshStandardMaterial({
        color: 0xffffff,
        transparent: true,
        opacity: 0.78,
        roughness: 0.22
      });
      const slate = new THREE.Mesh(sGeo, sMat);
      slate.position.set((i - 1.5) * 0.65, 2.1 + (1.5 - i) * 0.18, 2.5 - i * 1.75);
      const edgesMat = new THREE.LineBasicMaterial({ color: 0x1d4ed8 });
      slate.add(new THREE.LineSegments(new THREE.EdgesGeometry(sGeo), edgesMat));
      mlGroup.add(slate);
      mlSlates.push({ slate, sMat, edgesMat });
    }

    // 5 Dynamic 3D SHAP Feature Columns rising behind ML Slates
    const shap3DBars = [];
    for (let b = 0; b < 5; b++) {
      const barGeo = new THREE.BoxGeometry(0.46, 1.0, 0.46);
      const barMat = new THREE.MeshStandardMaterial({
        color: b < 3 ? 0xdc2626 : 0x1d4ed8,
        transparent: true,
        opacity: 0.85,
        roughness: 0.3
      });
      const bar = new THREE.Mesh(barGeo, barMat);
      bar.position.set((b - 2) * 0.92, 0.5, -5.2);
      mlGroup.add(bar);
      shap3DBars.push({ mesh: bar, mat: barMat, targetScaleY: 2.2 - b * 0.28 });
    }

    /* --- RAYCASTING FOR HOVER & CLICK ON ANY SERVER RACK OR CORE --- */
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    function handlePointer(clientX, clientY, isClick) {
      if (state.loginActive) return;
      pointer.x = (clientX / window.innerWidth) * 2 - 1;
      pointer.y = -(clientY / window.innerHeight) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(raycastTargets, false);

      if (hits.length > 0) {
        const key = hits[0].object.userData.nodeKey;
        state.hoveredNode = key;
        document.body.style.cursor = 'pointer';
        hoverTag.textContent = `${NETWORK_NODES[key].id} (${NETWORK_NODES[key].cidr})`;
        hoverTag.style.left = `${clientX}px`;
        hoverTag.style.top = `${clientY}px`;
        hoverTag.classList.add('visible');

        if (isClick) {
          openTelemetryCard(key, clientX, clientY);
        }
      } else {
        state.hoveredNode = null;
        document.body.style.cursor = 'default';
        hoverTag.classList.remove('visible');
      }
    }

    window.addEventListener('pointermove', (e) => {
      state.mouseX = (e.clientX / window.innerWidth - 0.5) * 2;
      state.mouseY = (e.clientY / window.innerHeight - 0.5) * 2;
      handlePointer(e.clientX, e.clientY, false);
    }, { passive: true });

    stageEl.addEventListener('click', (e) => {
      handlePointer(e.clientX, e.clientY, true);
    });

    window.addEventListener('resize', () => {
      camera.aspect = window.innerWidth / window.innerHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(window.innerWidth, window.innerHeight);
    });

    /* --- 60FPS CINEMATIC RENDER LOOP --- */
    let isTabVisible = !document.hidden;
    document.addEventListener('visibilitychange', () => {
      isTabVisible = !document.hidden;
    });

    let prevTime = performance.now();
    function animate(now) {
      state.rafId = requestAnimationFrame(animate);
      if (!isTabVisible) {
        prevTime = now;
        return;
      }

      const dt = Math.min((now - prevTime) / 1000, 0.05);
      prevTime = now;

      if (!prefersReducedMotion) {
        sharedUniforms.uTime.value += dt;
      }

      // Login portal zoom acceleration into Core-NIDS-Engine aperture
      state.loginBoost += ((state.loginActive ? 2.9 : 1.0) - state.loginBoost) * 0.09;
      sharedUniforms.uSpeedBoost.value = state.loginBoost;

      let targetPos, targetLook;
      if (state.loginActive) {
        targetPos = new THREE.Vector3(1.6, 2.55, 4.4);
        targetLook = new THREE.Vector3(1.6, 2.55, -8.0);
      } else {
        const t = Math.max(0, Math.min(1, state.scrollT));
        targetPos = cameraSpline.getPointAt(t);
        targetLook = lookAtSpline.getPointAt(t);
        if (!prefersReducedMotion) {
          targetPos.x += state.mouseX * 0.55 + Math.sin(now * 0.00035) * 0.25;
          targetPos.y += -state.mouseY * 0.32 + Math.cos(now * 0.0004) * 0.14;
        }
      }

      const damp = state.loginActive ? 0.095 : (prefersReducedMotion ? 0.25 : 0.065);
      camera.position.lerp(targetPos, damp);
      state.lookAt.x += (targetLook.x - state.lookAt.x) * damp;
      state.lookAt.y += (targetLook.y - state.lookAt.y) * damp;
      state.lookAt.z += (targetLook.z - state.lookAt.z) * damp;
      camera.lookAt(state.lookAt.x, state.lookAt.y, state.lookAt.z);

      // Update Depth Telemetry HUD
      const zVal = camera.position.z;
      const depthEl = document.getElementById('hud-depth');
      if (depthEl) {
        depthEl.textContent = `DEPTH Z${zVal >= 0 ? '+' : ''}${zVal.toFixed(1)}`;
      }

      // Core-NIDS Gimbal Rings & Crystalline Tensor Motion
      const coreObj = nodeObjects.core;
      if (coreObj && !prefersReducedMotion) {
        coreObj.coreCrystal.rotation.y += dt * 0.55;
        coreObj.coreCrystal.rotation.x = Math.sin(now * 0.0012) * 0.18;
        coreObj.gimbals[0].rotation.z += dt * 0.26;
        coreObj.gimbals[1].rotation.x += dt * 0.22;
        coreObj.gimbals[2].rotation.y -= dt * 0.32;
      }

      // Ambient data dust drift
      if (!prefersReducedMotion) {
        for (let i = 0; i < dustBase.length; i++) {
          const d = dustBase[i];
          skyDummy.position.set(
            d.x,
            d.y + Math.sin(now * 0.001 * d.speed + d.phase) * 0.28,
            d.z
          );
          skyDummy.scale.set(1, 1, 1);
          skyDummy.updateMatrix();
          dustMesh.setMatrixAt(i, skyDummy.matrix);
        }
        dustMesh.instanceMatrix.needsUpdate = true;
      }

      // Threat activity ramps cleanly across Scenes 04 (index 3) & 05 (index 4)
      const isThreatScene = state.activeScene === 3 || state.activeScene === 4;
      const threatTarget = state.activeScene === 3 ? 1.0 : (state.activeScene === 4 ? 0.72 : (state.activeScene === 5 ? 0.4 : 0.0));
      sharedUniforms.uThreatMix.value += (threatTarget - sharedUniforms.uThreatMix.value) * 0.08;

      // Volumetric Monitoring Plane sweeps across racks in Scenes 04–05
      if (isThreatScene && !prefersReducedMotion) {
        scanMat.uniforms.uActive.value += (1.0 - scanMat.uniforms.uActive.value) * 0.08;
        scanPlane.position.z = Math.sin(now * 0.0014) * 7.5 + 1.5;
      } else {
        scanMat.uniforms.uActive.value += (0.0 - scanMat.uniforms.uActive.value) * 0.1;
      }

      // Update Conduits & Packet Capsules
      const activeScen = ATTACK_SCENARIOS[state.activeScenario];
      conduits.forEach((c, idx) => {
        const isThreatPath = idx === activeScen.conduitIndex;
        c.mesh.material.uniforms.uIsThreat.value = isThreatPath ? 1.0 : 0.0;
        const focusNode = state.hoveredNode || state.selectedNode;
        const active = focusNode && c.nodes.includes(focusNode);
        c.mesh.material.uniforms.uHighlight.value += ((active ? 1.0 : 0.0) - c.mesh.material.uniforms.uHighlight.value) * 0.12;
      });

      for (let i = 0; i < pktData.length; i++) {
        const pd = pktData[i];
        const route = conduits[pd.routeIdx];
        const isThreatRoute = pd.routeIdx === activeScen.conduitIndex && sharedUniforms.uThreatMix.value > 0.35;
        const mult = isThreatRoute ? 1.9 : 1.0;
        const u = ((prefersReducedMotion ? 0 : sharedUniforms.uTime.value * pd.speed * mult * state.loginBoost) + pd.offset) % 1;
        const uNext = Math.min(0.999, u + 0.02);

        route.curve.getPointAt(u, tempPos);
        route.curve.getPointAt(uNext, tempLook);
        tempPktObj.position.copy(tempPos);
        tempPktObj.lookAt(tempLook);
        const sLen = isThreatRoute ? 1.45 : 1.0;
        tempPktObj.scale.set(1, 1, sLen);
        tempPktObj.updateMatrix();
        pktMesh.setMatrixAt(i, tempPktObj.matrix);

        if (isThreatRoute) {
          pktMesh.setColorAt(i, cThreatRed);
        } else {
          pktMesh.setColorAt(i, pd.routeIdx % 2 === 0 ? cHealthyCyan : cHealthyBlue);
        }
      }
      pktMesh.instanceMatrix.needsUpdate = true;
      if (pktMesh.instanceColor) pktMesh.instanceColor.needsUpdate = true;

      // Update Server Towers highlight & threat shield domes
      Object.keys(nodeObjects).forEach((key) => {
        const obj = nodeObjects[key];
        const isFocus = state.hoveredNode === key || state.selectedNode === key;
        const s = isFocus ? 1.09 : 1.0;
        obj.group.scale.lerp(new THREE.Vector3(s, s, s), 0.12);

        const isTarget = key === activeScen.targetNode && sharedUniforms.uThreatMix.value > 0.35;
        if (key === 'core') {
          obj.accentMat.color.setHex(sharedUniforms.uThreatMix.value > 0.5 ? 0xd97706 : 0x1d4ed8);
        } else {
          obj.accentMat.color.setHex(isTarget ? 0xdc2626 : 0x38bdf8);
          if (obj.edgeMat) obj.edgeMat.color.setHex(isTarget ? 0xdc2626 : (isFocus ? 0x1d4ed8 : 0x38bdf8));
          obj.beaconMat.color.setHex(isTarget ? 0xdc2626 : 0x1d4ed8);
          if (obj.shieldDomeMat) {
            const targetOp = isTarget ? 0.38 : 0.0;
            obj.shieldDomeMat.opacity += (targetOp - obj.shieldDomeMat.opacity) * 0.1;
            if (!prefersReducedMotion && isTarget) obj.shieldDome.rotation.y += dt * 0.55;
          }
        }
      });

      // Highlight active ML Slate & smoothly morph 3D SHAP Columns
      mlSlates.forEach((item, i) => {
        const isSel = state.activeMlStage === i;
        item.edgesMat.color.setHex(isSel ? 0x38bdf8 : 0x1d4ed8);
        item.sMat.opacity = isSel ? 0.94 : 0.68;
      });

      shap3DBars.forEach((b, idx) => {
        const tgtH = 0.6 + (activeScen.shapHeights[idx] || 0.4) * 2.8;
        b.mesh.scale.y += (tgtH - b.mesh.scale.y) * 0.1;
        b.mesh.position.y = b.mesh.scale.y * 0.5;
      });

      renderer.render(scene, camera);
    }

    state.rafId = requestAnimationFrame(animate);
    window.addEventListener('pagehide', () => {
      if (state.rafId) cancelAnimationFrame(state.rafId);
      renderer.dispose();
    }, { once: true });
  }

  /* ========================================================================
     4. 3D-ISOMETRIC 2D CANVAS FALLBACK RENDERER (NO-WEBGL SAFE)
     ======================================================================== */
  function initCanvas2DFallback() {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    stageEl.appendChild(canvas);

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    }
    window.addEventListener('resize', resize);
    resize();

    let phase = 0;
    let zoom = 1;

    function projectIso(x, y, z) {
      const cx = canvas.width * 0.64;
      const cy = canvas.height * 0.52;
      const scale = Math.min(canvas.width, canvas.height) * 0.036 * zoom;
      const px = cx + (x - z * 0.55) * scale + state.mouseX * 14;
      const py = cy + ((x + z) * 0.28 - y * 0.85) * scale + state.mouseY * 10;
      return { x: px, y: py };
    }

    function drawTower(x, z, h, color, labelKey) {
      const b = projectIso(x, 0, z);
      const t = projectIso(x, h, z);
      const w = 16 * zoom;
      ctx.fillStyle = color;
      ctx.fillRect(t.x - w * 0.5, t.y, w, Math.max(10, b.y - t.y));
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 1.2;
      ctx.strokeRect(t.x - w * 0.5, t.y, w, Math.max(10, b.y - t.y));
      return { x: t.x, y: t.y, key: labelKey };
    }

    let pts2D = [];
    canvas.addEventListener('click', (e) => {
      if (state.loginActive) return;
      for (const p of pts2D) {
        if (Math.hypot(e.clientX - p.x, e.clientY - p.y) <= 22) {
          openTelemetryCard(p.key, e.clientX, e.clientY);
          break;
        }
      }
    });

    function draw2D() {
      requestAnimationFrame(draw2D);
      if (!prefersReducedMotion) phase += state.loginActive ? 0.025 : 0.008;
      zoom += ((state.loginActive ? 1.65 : 1.0) - zoom) * 0.08;

      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Isometric ground grid
      ctx.strokeStyle = 'rgba(203, 213, 225, 0.45)';
      ctx.lineWidth = 1;
      for (let g = -12; g <= 12; g += 3) {
        const a = projectIso(g, 0, -12);
        const b = projectIso(g, 0, 12);
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        const c = projectIso(-12, 0, g);
        const d = projectIso(12, 0, g);
        ctx.beginPath(); ctx.moveTo(c.x, c.y); ctx.lineTo(d.x, d.y); ctx.stroke();
      }

      const scen = ATTACK_SCENARIOS[state.activeScenario];
      const links = [
        ['wan', 'tap'], ['wan', 'app'], ['wan', 'hpc'], ['wan', 'auth'],
        ['tap', 'core'], ['core', 'hpc'], ['core', 'auth'], ['hpc', 'vault'], ['core', 'soc']
      ];

      links.forEach(([a, b], idx) => {
        const pA = projectIso(NETWORK_NODES[a].pos[0], 1.2, NETWORK_NODES[a].pos[2]);
        const pB = projectIso(NETWORK_NODES[b].pos[0], 1.2, NETWORK_NODES[b].pos[2]);
        const isThreat = (state.activeScene === 3 || state.activeScene === 4) && idx === scen.conduitIndex;
        ctx.beginPath();
        ctx.moveTo(pA.x, pA.y);
        ctx.lineTo(pB.x, pB.y);
        ctx.strokeStyle = isThreat ? '#dc2626' : '#94a3b8';
        ctx.lineWidth = isThreat ? 2.5 : 1.4;
        ctx.stroke();

        const t = (phase + idx * 0.17) % 1;
        ctx.beginPath();
        ctx.arc(pA.x + (pB.x - pA.x) * t, pA.y + (pB.y - pA.y) * t, 4, 0, Math.PI * 2);
        ctx.fillStyle = isThreat ? '#dc2626' : '#38bdf8';
        ctx.fill();
      });

      pts2D = Object.keys(NETWORK_NODES).map((k) => {
        const n = NETWORK_NODES[k];
        const isTarget = (state.activeScene === 3 || state.activeScene === 4) && k === scen.targetNode;
        const col = k === 'core' ? '#0f2540' : (isTarget ? '#dc2626' : '#1d4ed8');
        return drawTower(n.pos[0], n.pos[2], n.height, col, k);
      });
    }
    requestAnimationFrame(draw2D);
  }

  /* ========================================================================
     5. SCROLL SYNCHRONIZATION, MOBILE DRAWER & 7-WAYPOINT RAIL
     ======================================================================== */
  const sceneBands = Array.from(document.querySelectorAll('.scene-band'));
  const railBtns = Array.from(document.querySelectorAll('.waypoint-rail button'));
  const hudZone = document.getElementById('hud-zone');
  const hudState = document.getElementById('hud-state');
  const hudPulse = document.getElementById('hud-pulse');

  function updateScrollProgress() {
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    state.scrollT = docHeight > 0 ? Math.max(0, Math.min(1, window.scrollY / docHeight)) : 0;
  }

  window.addEventListener('scroll', updateScrollProgress, { passive: true });
  updateScrollProgress();

  function setActiveScene(idx) {
    state.activeScene = idx;
    const meta = SCENE_META[idx] || SCENE_META[0];
    if (hudZone) hudZone.textContent = meta.zone;
    if (hudState) hudState.textContent = meta.status;
    if (hudPulse) hudPulse.className = 'hud-pulse' + (meta.pulse ? ` ${meta.pulse}` : '');

    document.body.classList.toggle('scene-platform', idx >= 5);
    railBtns.forEach((b, i) => b.setAttribute('aria-current', i === idx ? 'true' : 'false'));
  }

  const sceneObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-inview');
          setActiveScene(Number(entry.target.dataset.scene));
        }
      });
    },
    { threshold: 0.35 }
  );
  sceneBands.forEach((b) => sceneObserver.observe(b));
  if (sceneBands[0]) sceneBands[0].classList.add('is-inview');

  railBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.target);
      if (target) target.scrollIntoView({ behavior: prefersReducedMotion ? 'auto' : 'smooth' });
    });
  });

  const mobileMenuBtn = document.getElementById('mobile-menu-btn');
  const mobileDrawer = document.getElementById('mobile-drawer');
  if (mobileMenuBtn && mobileDrawer) {
    mobileMenuBtn.addEventListener('click', () => {
      const isOpen = mobileDrawer.classList.toggle('open');
      mobileMenuBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    });
  }

  /* ========================================================================
     6. NODE TELEMETRY INSPECTOR, SCENARIO SIMULATOR & SHAP SYNC
     ======================================================================== */
  const popover = document.getElementById('telemetry-popover');
  const nodeChips = Array.from(document.querySelectorAll('.node-chip'));

  function openTelemetryCard(key, clientX, clientY) {
    const info = NETWORK_NODES[key];
    if (!info || !popover) return;
    state.selectedNode = key;
    nodeChips.forEach((c) => c.classList.toggle('active', c.dataset.node === key));

    document.getElementById('insp-node-name').textContent = info.id;
    document.getElementById('insp-node-cidr').textContent = info.cidr;
    document.getElementById('insp-node-pps').textContent = info.pps;
    document.getElementById('insp-node-proto').textContent = info.proto;
    const stEl = document.getElementById('insp-node-status');
    stEl.textContent = info.status;
    stEl.style.color = info.statusColor;
    document.getElementById('insp-node-role').textContent = info.role;

    const left = Math.min(Math.max(20, (clientX || window.innerWidth * 0.56) - 160), window.innerWidth - 356);
    const top = Math.min(Math.max(88, (clientY || window.innerHeight * 0.36) - 60), window.innerHeight - 270);
    popover.style.left = `${left}px`;
    popover.style.top = `${top}px`;
    popover.classList.add('visible');
    popover.setAttribute('aria-hidden', 'false');
  }

  function closeTelemetryCard() {
    if (!popover) return;
    popover.classList.remove('visible');
    popover.setAttribute('aria-hidden', 'true');
  }

  const closePopoverBtn = document.getElementById('popover-close-btn');
  if (closePopoverBtn) closePopoverBtn.addEventListener('click', closeTelemetryCard);

  nodeChips.forEach((chip) => {
    chip.addEventListener('click', (e) => {
      const r = e.currentTarget.getBoundingClientRect();
      openTelemetryCard(chip.dataset.node, r.right + 160, r.top - 30);
    });
  });

  function renderBarList(containerId, items) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = items
      .map(
        (b) => `
        <div>
          <div class="shap-head">
            <span class="mono">${b.label}</span>
            <span class="mono">${b.val}</span>
          </div>
          <div class="shap-bar-bg">
            <div class="shap-bar-fill ${b.cls || ''}" style="width: ${b.pct}%;"></div>
          </div>
        </div>`
      )
      .join('');
  }

  function updateMlDetailPanel() {
    const scen = ATTACK_SCENARIOS[state.activeScenario];
    const refEl = document.getElementById('ml-active-alert-ref');
    if (refEl) refEl.textContent = scen.id;

    const stageConfigs = [
      {
        badge: 'STAGE 01 // HEADER SANITIZATION',
        title: '64-Byte Header Truncation & Lock-Free Ring Buffer',
        desc: 'Optical-SPAN-Tap slices L2–L4 headers at 64 bytes and strips all application payloads before writing to the Core-NIDS ring buffer, guaranteeing zero PII exposure.',
        bars: [
          { label: 'header_truncation_limit', val: '64 Bytes', pct: 14, cls: '' },
          { label: 'payload_pii_retained', val: '0.0%', pct: 2, cls: 'safe' },
          { label: 'ring_buffer_ingest', val: '248.6 kpps', pct: 76, cls: '' }
        ]
      },
      {
        badge: 'STAGE 02 // 41-FEATURE VECTOR EXTRACTION',
        title: 'Sliding 2-Second Flow Window & Flag Vectorization',
        desc: `Extracts duration, protocol_type, src_bytes, serror_rate, dst_host_srv_count, and syn_ack_ratio for ${scen.id} (${scen.conduitLabel}).`,
        bars: scen.shapDrivers.map((d) => ({ label: d.label.split(' ')[0], val: 'Extracted', pct: d.pct, cls: '' }))
      },
      {
        badge: 'STAGE 03 // HYBRID ENSEMBLE INFERENCE',
        title: 'Random Forest + XGBoost + LSTM Scoring (< 12ms)',
        desc: `Calibrated multi-model ensemble evaluates extracted feature vectors for ${scen.id} against normal institutional baseline distributions.`,
        bars: scen.ensembleScores
      },
      {
        badge: 'STAGE 04 // SHAP FEATURE ATTRIBUTION',
        title: `Auditable SHAP Risk Drivers for ${scen.id}`,
        desc: 'Shapley additive explanations quantify exact per-feature contributions so SOC operators can verify the model verdict before containment.',
        bars: scen.shapDrivers
      }
    ];

    const activeCfg = stageConfigs[state.activeMlStage];
    document.getElementById('ml-stage-badge').textContent = activeCfg.badge;
    document.getElementById('ml-stage-title').textContent = activeCfg.title;
    document.getElementById('ml-stage-desc').textContent = activeCfg.desc;
    renderBarList('ml-stage-bars', activeCfg.bars);
  }

  const scenarioBtns = Array.from(document.querySelectorAll('.scenario-btn'));
  scenarioBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.scenario;
      state.activeScenario = key;
      const scen = ATTACK_SCENARIOS[key];
      scenarioBtns.forEach((b) => b.classList.toggle('active', b === btn));

      document.getElementById('sim-vector-badge').textContent = scen.badge;
      document.getElementById('sim-conduit-label').textContent = scen.conduitLabel;
      document.getElementById('sim-telemetry-metric').textContent = scen.metric;
      updateMlDetailPanel();
    });
  });

  const mlCards = Array.from(document.querySelectorAll('.ml-card'));
  mlCards.forEach((card) => {
    card.addEventListener('click', () => {
      const idx = Number(card.dataset.mlstage);
      state.activeMlStage = idx;
      mlCards.forEach((c, i) => {
        const active = i === idx;
        c.classList.toggle('active', active);
        c.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      updateMlDetailPanel();
    });
  });

  updateMlDetailPanel();

  const catBtns = Array.from(document.querySelectorAll('.cat-btn'));
  const dashRows = Array.from(document.querySelectorAll('#dash-alert-tbody tr'));

  function selectDashboardFlow(flowId) {
    const info = FLOW_DRAWER_DATA[flowId];
    if (!info) return;
    dashRows.forEach((r) => r.classList.toggle('selected', r.dataset.flow === flowId));
    document.getElementById('drawer-flow-id').textContent = flowId;
    document.getElementById('drawer-flow-title').textContent = info.title;
    document.getElementById('drawer-flow-desc').textContent = info.desc;
    renderBarList('drawer-shap-bars', info.bars);
  }

  dashRows.forEach((row) => {
    row.addEventListener('click', () => selectDashboardFlow(row.dataset.flow));
  });

  document.querySelectorAll('.inspect-shap-btn').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      selectDashboardFlow(btn.dataset.flow);
    });
  });

  catBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const cat = btn.dataset.cat;
      catBtns.forEach((b) => b.classList.toggle('active', b === btn));
      dashRows.forEach((row) => {
        row.style.display = cat === 'All' || row.dataset.cat === cat ? '' : 'none';
      });
    });
  });

  selectDashboardFlow('ALT-9402');

  /* ========================================================================
     7. 750MS SPATIAL PORTAL LOGIN TRANSITION & REAL NIDS AUTH
     ======================================================================== */
  const loginOverlay = document.getElementById('login-portal-overlay');
  const loginCard = document.getElementById('login-portal-card');
  const operatorInput = document.getElementById('portal-operator-id');
  const mfaToggle = document.getElementById('mfa-hardware-toggle');
  const mfaBox = document.getElementById('mfa-token-box');
  const authStatus = document.getElementById('portal-auth-status');
  let lastTriggerEl = null;

  if (mfaToggle && mfaBox) {
    mfaToggle.addEventListener('change', () => {
      mfaBox.classList.toggle('visible', mfaToggle.checked);
      if (mfaToggle.checked) {
        document.getElementById('portal-mfa-code').focus();
      }
    });
  }

  function openLoginPortal(triggerEl) {
    lastTriggerEl = triggerEl || document.activeElement;
    state.savedScrollY = window.scrollY;
    closeTelemetryCard();
    if (hoverTag) hoverTag.classList.remove('visible');
    if (mobileDrawer) mobileDrawer.classList.remove('open');
    state.loginActive = true;

    document.body.classList.add('login-active');
    if (loginOverlay) loginOverlay.setAttribute('aria-hidden', 'false');

    setTimeout(() => {
      if (operatorInput) operatorInput.focus();
    }, prefersReducedMotion ? 10 : 480);
  }

  function closeLoginPortal() {
    state.loginActive = false;
    document.body.classList.remove('login-active');
    if (loginOverlay) loginOverlay.setAttribute('aria-hidden', 'true');
    if (authStatus) authStatus.classList.remove('visible', 'error');

    window.scrollTo({ top: state.savedScrollY, behavior: 'auto' });
    updateScrollProgress();

    if (lastTriggerEl && typeof lastTriggerEl.focus === 'function') {
      lastTriggerEl.focus();
    }
  }

  const isAlreadyLoggedIn = !!(window.NidsAuth && window.NidsAuth.isLoggedIn());

  ['nav-signin-btn', 'hero-signin-btn', 'cta-console-btn'].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (isAlreadyLoggedIn) {
      if (id === 'nav-signin-btn') {
        const span = el.querySelector('span');
        if (span) span.textContent = 'Go to Dashboard';
      } else {
        el.textContent = 'Go to Dashboard';
      }
      el.addEventListener('click', () => {
        window.location.href = window.NidsAuth.homeUrl();
      });
    } else {
      el.addEventListener('click', () => openLoginPortal(el));
    }
  });

  const returnBtn = document.getElementById('return-network-btn');
  if (returnBtn) returnBtn.addEventListener('click', closeLoginPortal);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (state.loginActive) closeLoginPortal();
      else closeTelemetryCard();
      return;
    }
    if (e.key === 'Tab' && state.loginActive && loginCard) {
      const focusables = Array.from(loginCard.querySelectorAll('a[href], button, input, [tabindex]:not([tabindex="-1"])')).filter(
        (el) => el.offsetParent !== null
      );
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  const portalSubmitBtn = document.querySelector('#portal-login-form button[type="submit"]');
  const portalForm = document.getElementById('portal-login-form');

  if (portalForm) {
    portalForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const opVal = operatorInput.value.trim();
      const passVal = document.getElementById('portal-passphrase').value;
      const mfaVal = document.getElementById('portal-mfa-code').value.trim();

      authStatus.classList.remove('error');
      if (!opVal || !passVal) {
        authStatus.textContent = 'Please enter both your Email / Operator ID and Password.';
        authStatus.classList.add('visible', 'error');
        operatorInput.focus();
        return;
      }
      if (mfaToggle && mfaToggle.checked && !/^\d{6}$/.test(mfaVal)) {
        authStatus.textContent = 'Please enter a valid 6-digit MFA authenticator code.';
        authStatus.classList.add('visible', 'error');
        document.getElementById('portal-mfa-code').focus();
        return;
      }

      if (!window.NidsApi || !window.NidsAuth) {
        window.location.href = 'pages/login.html';
        return;
      }

      if (portalSubmitBtn) portalSubmitBtn.disabled = true;
      authStatus.textContent = 'Verifying operator credentials...';
      authStatus.classList.add('visible');

      const res = await window.NidsApi.login(opVal, passVal);

      if (!res || !res.ok) {
        if (portalSubmitBtn) portalSubmitBtn.disabled = false;
        authStatus.textContent = (res && res.error) || 'Incorrect email or password.';
        authStatus.classList.add('visible', 'error');
        return;
      }

      if (res.data && res.data.otpRequired) {
        window.NidsAuth.setPendingOtp(res.data.tempToken, res.data.user);
        if (mfaToggle && mfaToggle.checked && /^\d{6}$/.test(mfaVal)) {
          authStatus.textContent = 'Verifying 6-digit authenticator token...';
          const otpRes = await window.NidsApi.verifyOtp(res.data.tempToken, mfaVal);
          if (!otpRes || !otpRes.ok) {
            if (portalSubmitBtn) portalSubmitBtn.disabled = false;
            authStatus.textContent = (otpRes && otpRes.error) || 'Invalid 6-digit verification code.';
            authStatus.classList.add('visible', 'error');
            return;
          }
          window.NidsAuth.setSession(otpRes.data.token, otpRes.data.user, otpRes.data.expiresAt);
          authStatus.textContent = `Session verified for ${otpRes.data.user.name}. Entering Core-NIDS console...`;
          window.location.href = 'pages/overview.html';
          return;
        }
        authStatus.textContent = 'Credentials accepted. Redirecting to 2-factor authenticator verification...';
        window.location.href = 'pages/otp.html';
        return;
      }

      window.NidsAuth.setSession(res.data.token, res.data.user, res.data.expiresAt);
      window.location.href = 'pages/overview.html';
    });
  }

  bootSpatialWorld();
})();
