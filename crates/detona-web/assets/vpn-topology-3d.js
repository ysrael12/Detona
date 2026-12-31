// Three.js 3D hardware & tunnel diorama. Colors sync with CSS tokens; zero off-screen work.
(function () {
  "use strict";

  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const HOME = { theta: 0.64, phi: 1.04, radius: 17.5 };
  const LIMITS = { phiMin: 0.3, phiMax: Math.PI / 2 - 0.06, radiusMin: 7.5, radiusMax: 30 };
  const ROTATE_STEP = 0.16;
  const ZOOM_STEP = 1.6;
  const FLOOR_Y = -1.6;

  const KIND_TOKENS = {
    gateway: "--node-gateway",
    wireguard: "--node-wg",
    wireguard_peer: "--node-wg",
    ipsec_site: "--node-ipsec",
    openvpn: "--node-openvpn",
    zone_wan: "--node-wan",
    zone_dmz: "--node-dmz",
    zone_vpn: "--node-vpn-zone",
  };
  const PROTOCOL_TOKENS = {
    wireguard: "--node-wg",
    ipsec_vti: "--node-ipsec",
    ipsec_policy: "--node-ipsec",
    openvpn: "--node-openvpn",
  };

  let mounted = null;
  let mountToken = 0;

  const clamp = (value, min, max) => Math.max(min, Math.min(max, value));
  const token = (name) =>
    window.getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  function showFallback(stage, message) {
    const el = document.createElement("div");
    el.className = "webgl-fallback";
    el.setAttribute("role", "status");
    el.textContent = message;
    stage.appendChild(el);
    document.querySelectorAll("[data-3d]").forEach((btn) => {
      btn.disabled = true;
    });
  }

  function inspectNode(id) {
    window.htmx.ajax("GET", "/ui/vpn-topology/node/" + encodeURIComponent(id), {
      target: "#vpn-node-inspector",
      swap: "innerHTML",
    });
  }

  // Builds multi-part procedural 3D network hardware assemblies instead of bare primitives.
  function buildHardwareNode(THREE, node, palette) {
    const accentToken = KIND_TOKENS[node.kind] || "--node-lan";
    const alpha = node.illustrative ? 0.58 : 1;
    const isSample = Boolean(node.illustrative);

    const group = new THREE.Group();
    group.position.set(node.x, node.y, node.z);
    group.userData.nodeId = node.id;

    const accentMaterials = [];
    const makeChassisMat = () =>
      palette.register(
        new THREE.MeshStandardMaterial({
          metalness: 0.45,
          roughness: 0.42,
          transparent: isSample,
          opacity: alpha,
        }),
        "--bg-surface"
      );

    const makeDarkMetalMat = () =>
      palette.register(
        new THREE.MeshStandardMaterial({
          metalness: 0.55,
          roughness: 0.34,
          transparent: isSample,
          opacity: alpha,
        }),
        "--bg-inset"
      );

    const makeAccentMat = (emissiveBoost) => {
      const m = palette.register(
        new THREE.MeshStandardMaterial({
          emissiveIntensity: emissiveBoost,
          metalness: 0.28,
          roughness: 0.32,
          transparent: isSample,
          opacity: alpha,
        }),
        accentToken
      );
      accentMaterials.push({ mat: m, base: emissiveBoost });
      return m;
    };

    const makeEdgeLines = (geom, tokenName) =>
      new THREE.LineSegments(
        new THREE.EdgesGeometry(geom, 22),
        palette.register(
          new THREE.LineBasicMaterial({
            transparent: true,
            opacity: isSample ? 0.4 : 0.78,
          }),
          tokenName || "--border-control"
        )
      );

    const addPart = (parent, geom, mat, x, y, z, withEdges, edgeToken) => {
      const mesh = new THREE.Mesh(geom, mat);
      mesh.position.set(x || 0, y || 0, z || 0);
      mesh.userData.nodeId = node.id;
      if (withEdges) {
        mesh.add(makeEdgeLines(geom, edgeToken));
      }
      parent.add(mesh);
      return mesh;
    };

    const chassisMat = makeChassisMat();
    const darkMat = makeDarkMetalMat();
    const accentMat = makeAccentMat(0.28);
    const ledMat = makeAccentMat(0.65);

    const anim = {
      rotators: [],
      labelOffsetY: 1.25,
    };

    switch (node.kind) {
      case "gateway": {
        // 2U dual-blade NGFW rack appliance + floating security core + dual gyroscopic rings
        anim.labelOffsetY = 1.65;
        addPart(group, new THREE.CylinderGeometry(1.18, 1.32, 0.16, 8), darkMat, 0, -0.78, 0, true);
        for (let u = 0; u < 2; u += 1) {
          const y = -0.52 + u * 0.34;
          addPart(group, new THREE.BoxGeometry(1.72, 0.26, 1.36), chassisMat, 0, y, 0, true);
          // Front bezel LED strip & SFP+ port banks
          addPart(group, new THREE.BoxGeometry(1.5, 0.08, 0.04), ledMat, 0, y + 0.03, 0.69, false);
          for (let p = -3; p <= 3; p += 1) {
            if (p === 0) continue;
            addPart(group, new THREE.BoxGeometry(0.12, 0.07, 0.05), darkMat, p * 0.2, y - 0.05, 0.69, false);
          }
        }
        // Floating crystalline NGFW inspection core above chassis
        const core = addPart(
          group,
          new THREE.OctahedronGeometry(0.48, 0),
          ledMat,
          0,
          0.52,
          0,
          true,
          accentToken
        );
        const gyroA = new THREE.Mesh(new THREE.TorusGeometry(0.78, 0.032, 10, 48), accentMat);
        gyroA.position.y = 0.52;
        gyroA.rotation.x = Math.PI / 2.4;
        gyroA.userData.nodeId = node.id;
        group.add(gyroA);

        const gyroB = new THREE.Mesh(new THREE.TorusGeometry(0.96, 0.024, 10, 48), darkMat);
        gyroB.position.y = 0.52;
        gyroB.rotation.x = Math.PI / 3.1;
        gyroB.rotation.y = Math.PI / 4;
        gyroB.userData.nodeId = node.id;
        group.add(gyroB);

        anim.rotators.push({ obj: core, axis: "y", speed: 0.55 });
        anim.rotators.push({ obj: gyroA, axis: "z", speed: 0.7 });
        anim.rotators.push({ obj: gyroB, axis: "x", speed: -0.45 });
        break;
      }

      case "ipsec_site": {
        // 3-blade datacenter / branch office server tower + encrypted vault crown
        anim.labelOffsetY = 1.45;
        addPart(group, new THREE.BoxGeometry(1.36, 0.14, 1.36), darkMat, 0, -0.74, 0, true);
        for (let b = 0; b < 3; b += 1) {
          const by = -0.46 + b * 0.36;
          addPart(group, new THREE.BoxGeometry(1.16, 0.28, 1.16), chassisMat, 0, by, 0, true);
          addPart(group, new THREE.BoxGeometry(0.84, 0.07, 0.05), ledMat, -0.06, by, 0.59, false);
          addPart(group, new THREE.BoxGeometry(0.12, 0.12, 0.05), accentMat, 0.44, by, 0.59, false);
        }
        // Vault shackle arch on top symbolizing IKEv2/ESP site-to-site encryption
        addPart(group, new THREE.BoxGeometry(0.62, 0.24, 0.46), accentMat, 0, 0.62, 0, true, accentToken);
        const arch = new THREE.Mesh(
          new THREE.TorusGeometry(0.2, 0.045, 10, 24, Math.PI),
          ledMat
        );
        arch.position.set(0, 0.74, 0);
        arch.userData.nodeId = node.id;
        group.add(arch);
        break;
      }

      case "wireguard": {
        // Hexagonal crypto concentrator hub + vertical transceiver mast + orbital halo
        anim.labelOffsetY = 1.38;
        addPart(group, new THREE.CylinderGeometry(0.88, 0.98, 0.16, 6), darkMat, 0, -0.52, 0, true);
        addPart(group, new THREE.CylinderGeometry(0.74, 0.82, 0.54, 6), chassisMat, 0, -0.15, 0, true);
        addPart(group, new THREE.CylinderGeometry(0.54, 0.68, 0.2, 6), accentMat, 0, 0.22, 0, true, accentToken);
        // Transceiver mast & beacon tip
        addPart(group, new THREE.CylinderGeometry(0.05, 0.07, 0.52, 10), darkMat, 0, 0.56, 0, false);
        addPart(group, new THREE.SphereGeometry(0.13, 16, 12), ledMat, 0, 0.84, 0, false);
        const halo = new THREE.Mesh(new THREE.TorusGeometry(0.92, 0.03, 10, 36), ledMat);
        halo.rotation.x = Math.PI / 2;
        halo.position.y = -0.05;
        halo.userData.nodeId = node.id;
        group.add(halo);
        break;
      }

      case "wireguard_peer": {
        // Admin laptop / remote workstation (angled screen + keyboard deck + glowing display)
        anim.labelOffsetY = 1.05;
        addPart(group, new THREE.CylinderGeometry(0.66, 0.74, 0.1, 16), darkMat, 0, -0.38, 0, true);
        // Keyboard base
        addPart(group, new THREE.BoxGeometry(0.92, 0.07, 0.64), chassisMat, 0, -0.28, 0.08, true);
        addPart(group, new THREE.BoxGeometry(0.76, 0.02, 0.42), darkMat, 0, -0.24, 0.06, false);
        // Tilted screen assembly
        const lid = new THREE.Group();
        lid.position.set(0, -0.25, -0.22);
        lid.rotation.x = -0.24;
        addPart(lid, new THREE.BoxGeometry(0.92, 0.62, 0.06), chassisMat, 0, 0.31, 0, true);
        addPart(lid, new THREE.BoxGeometry(0.8, 0.48, 0.02), ledMat, 0, 0.32, 0.035, false);
        group.add(lid);
        break;
      }

      case "openvpn": {
        // Dual concentric TLS tunnel portal on technical cradle
        anim.labelOffsetY = 1.32;
        addPart(group, new THREE.BoxGeometry(1.1, 0.14, 0.56), darkMat, 0, -0.58, 0, true);
        const outerRing = new THREE.Mesh(new THREE.TorusGeometry(0.62, 0.1, 14, 40), chassisMat);
        outerRing.position.y = 0.08;
        outerRing.userData.nodeId = node.id;
        outerRing.add(makeEdgeLines(outerRing.geometry, accentToken));
        group.add(outerRing);

        const innerRing = new THREE.Mesh(new THREE.TorusGeometry(0.42, 0.045, 12, 36), ledMat);
        innerRing.position.y = 0.08;
        innerRing.userData.nodeId = node.id;
        group.add(innerRing);

        addPart(group, new THREE.OctahedronGeometry(0.18, 0), ledMat, 0, 0.08, 0, false);
        anim.rotators.push({ obj: innerRing, axis: "y", speed: 0.5 });
        break;
      }

      case "zone_wan": {
        // Geodesic global internet node + uplink pedestal
        anim.labelOffsetY = 1.35;
        addPart(group, new THREE.CylinderGeometry(0.62, 0.78, 0.16, 12), darkMat, 0, -0.58, 0, true);
        const globeGeom = new THREE.IcosahedronGeometry(0.62, 1);
        const globeCore = new THREE.Mesh(new THREE.SphereGeometry(0.38, 18, 14), accentMat);
        globeCore.position.y = 0.14;
        globeCore.userData.nodeId = node.id;
        group.add(globeCore);

        const cage = new THREE.LineSegments(
          new THREE.WireframeGeometry(globeGeom),
          palette.register(new THREE.LineBasicMaterial({ transparent: true, opacity: 0.85 }), accentToken)
        );
        cage.position.y = 0.14;
        group.add(cage);

        const eqRing = new THREE.Mesh(new THREE.TorusGeometry(0.74, 0.025, 8, 40), ledMat);
        eqRing.position.y = 0.14;
        eqRing.rotation.x = Math.PI / 2.6;
        eqRing.userData.nodeId = node.id;
        group.add(eqRing);
        anim.rotators.push({ obj: cage, axis: "y", speed: 0.28 });
        break;
      }

      case "zone_dmz": {
        // Dual 1U public-facing server blades with front status bus
        anim.labelOffsetY = 1.1;
        addPart(group, new THREE.BoxGeometry(1.56, 0.12, 1.08), darkMat, 0, -0.42, 0, true);
        for (let s = 0; s < 2; s += 1) {
          const sy = -0.2 + s * 0.26;
          addPart(group, new THREE.BoxGeometry(1.44, 0.2, 0.96), chassisMat, 0, sy, 0, true);
          addPart(group, new THREE.BoxGeometry(0.96, 0.06, 0.04), ledMat, -0.14, sy, 0.49, false);
          addPart(group, new THREE.BoxGeometry(0.18, 0.06, 0.04), accentMat, 0.52, sy, 0.49, false);
        }
        break;
      }

      default: {
        // 24-port enterprise L2/L3 network switch (zone_lan / zone_vpn)
        anim.labelOffsetY = 1.05;
        addPart(group, new THREE.BoxGeometry(1.54, 0.32, 0.98), chassisMat, 0, -0.14, 0, true);
        addPart(group, new THREE.BoxGeometry(1.42, 0.06, 0.86), accentMat, 0, 0.05, 0, false);
        // Two rows of illuminated RJ45 switch ports on front panel
        for (let row = 0; row < 2; row += 1) {
          for (let col = -4; col <= 4; col += 1) {
            const mat = (col + row) % 2 === 0 ? ledMat : darkMat;
            addPart(
              group,
              new THREE.BoxGeometry(0.1, 0.055, 0.04),
              mat,
              col * 0.14,
              -0.1 - row * 0.09,
              0.5,
              false
            );
          }
        }
        break;
      }
    }

    // Ground anchor pad + vertical drop stem down to the grid floor (spatial depth cue)
    const dropHeight = Math.max(0.1, node.y - FLOOR_Y);
    const padY = -dropHeight + 0.02;
    const baseRing = new THREE.Mesh(
      new THREE.RingGeometry(0.62, 0.82, 32),
      makeAccentMat(0.45)
    );
    baseRing.rotation.x = -Math.PI / 2;
    baseRing.position.y = padY;
    baseRing.userData.nodeId = node.id;
    group.add(baseRing);

    const baseDisc = new THREE.Mesh(
      new THREE.CircleGeometry(0.6, 32),
      palette.register(
        new THREE.MeshBasicMaterial({
          transparent: true,
          opacity: isSample ? 0.12 : 0.22,
        }),
        accentToken
      )
    );
    baseDisc.rotation.x = -Math.PI / 2;
    baseDisc.position.y = padY - 0.005;
    baseDisc.userData.nodeId = node.id;
    group.add(baseDisc);

    if (dropHeight > 0.55) {
      const stemPts = [new THREE.Vector3(0, -0.45, 0), new THREE.Vector3(0, padY, 0)];
      const stem = new THREE.Line(
        new THREE.BufferGeometry().setFromPoints(stemPts),
        palette.register(
          new THREE.LineDashedMaterial({
            dashSize: 0.16,
            gapSize: 0.12,
            transparent: true,
            opacity: 0.55,
          }),
          accentToken
        )
      );
      stem.computeLineDistances();
      group.add(stem);
    }

    // Invisible bounding hit-proxy so hovering/clicking small details feels effortless
    const hitProxy = new THREE.Mesh(
      new THREE.SphereGeometry(node.kind === "gateway" ? 1.35 : 1.0, 12, 10),
      new THREE.MeshBasicMaterial({ visible: false })
    );
    hitProxy.position.y = 0.05;
    hitProxy.userData.nodeId = node.id;
    group.add(hitProxy);

    group.userData.setHighlighted = (active) => {
      const boost = active ? 0.55 : 0;
      accentMaterials.forEach((entry) => {
        entry.mat.emissiveIntensity = entry.base + boost;
      });
      baseRing.scale.setScalar(active ? 1.24 : 1);
    };

    group.userData.anim = anim;
    group.userData.hitProxy = hitProxy;
    return group;
  }

  function buildScene(THREE, stage, graph, renderer) {
    const listeners = new AbortController();
    const on = (target, name, handler, options) =>
      target.addEventListener(name, handler, { ...options, signal: listeners.signal });

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 130);
    const dom = renderer.domElement;
    dom.className = "vpn-3d-canvas";
    stage.prepend(dom);

    const view = { ...HOME };
    let autoOrbit = !reducedMotion.matches;
    let animatePackets = !reducedMotion.matches;
    let onScreen = true;
    let rafId = 0;
    let lastTime = 0;
    let hoveredId = null;

    const palette = {
      entries: [],
      register(material, name) {
        this.entries.push({ material, name });
        return material;
      },
    };

    // 3-point studio lighting so metallic edges and bevels have crisp depth
    const hemi = new THREE.HemisphereLight(0xffffff, 0x334155, 0.85);
    scene.add(hemi);
    const keyLight = new THREE.DirectionalLight(0xffffff, 1.05);
    keyLight.position.set(11, 18, 13);
    scene.add(keyLight);
    const rimLight = new THREE.DirectionalLight(0xffffff, 0.48);
    rimLight.position.set(-13, 9, -11);
    scene.add(rimLight);

    scene.fog = new THREE.FogExp2(0x000000, 0.014);

    let grid = null;
    function applyTheme() {
      palette.entries.forEach(({ material, name }) => {
        const val = token(name);
        if (!val) return;
        material.color.set(val);
        if (material.emissive) material.emissive.set(val);
      });
      const bg = token("--bg-inset");
      if (bg) {
        scene.fog.color.set(bg);
        hemi.groundColor.set(bg);
      }
      if (grid) {
        scene.remove(grid);
        grid.geometry.dispose();
        grid.material.dispose();
      }
      grid = new THREE.GridHelper(30, 30, token("--border-control"), token("--border-subtle"));
      grid.position.y = FLOOR_Y;
      scene.add(grid);
      requestRender();
    }

    // ---- Hardware Nodes, Projected Labels & Tunnel Links ----
    const labelLayer = document.getElementById("vpn-3d-labels");
    labelLayer.replaceChildren();
    const nodesById = new Map();
    const pickable = [];
    const labels = [];
    const animatables = [];

    graph.nodes.forEach((node) => {
      const group = buildHardwareNode(THREE, node, palette);
      scene.add(group);
      nodesById.set(node.id, group);
      pickable.push(group.userData.hitProxy);
      if (group.userData.anim.rotators.length > 0) {
        animatables.push(...group.userData.anim.rotators);
      }

      const el = document.createElement("div");
      el.className = "node-label";
      el.textContent = node.illustrative ? node.label + " (sample)" : node.label;
      labelLayer.appendChild(el);
      labels.push({
        el,
        group,
        offsetY: group.userData.anim.labelOffsetY,
        width: el.offsetWidth,
        height: el.offsetHeight,
      });
    });

    // Bidirectional encrypted tunnel conduits + tangent-aligned data capsules
    const packets = [];
    const tangent = new THREE.Vector3();
    graph.edges.forEach((edge, index) => {
      const from = nodesById.get(edge.from);
      const to = nodesById.get(edge.to);
      if (!from || !to) return;

      const p0 = from.position.clone();
      const p2 = to.position.clone();
      const mid = p0.clone().add(p2).multiplyScalar(0.5);
      mid.y += edge.is_backup ? 2.6 : 1.3 + (index % 3) * 0.32;
      const curve = new THREE.QuadraticBezierCurve3(p0, mid, p2);
      const name = PROTOCOL_TOKENS[edge.protocol] || "--node-lan";

      if (edge.is_backup) {
        const line = new THREE.Line(
          new THREE.BufferGeometry().setFromPoints(curve.getPoints(64)),
          palette.register(
            new THREE.LineDashedMaterial({ dashSize: 0.36, gapSize: 0.22 }),
            name
          )
        );
        line.computeLineDistances();
        scene.add(line);
      } else {
        const outerMat = palette.register(
          new THREE.MeshStandardMaterial({
            emissiveIntensity: 0.28,
            metalness: 0.25,
            roughness: 0.38,
          }),
          name
        );
        scene.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 48, 0.068, 10, false), outerMat));

        // Subtle translucent sheath around encrypted VPN tunnels (excluding plain zone links)
        if (edge.protocol !== "zone") {
          const sheathMat = palette.register(
            new THREE.MeshBasicMaterial({
              transparent: true,
              opacity: 0.14,
            }),
            name
          );
          scene.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 36, 0.14, 10, false), sheathMat));
        }
      }

      if (edge.active) {
        const streams = edge.protocol === "zone" || edge.is_backup ? 1 : 2;
        for (let s = 0; s < streams; s += 1) {
          const pktGroup = new THREE.Group();
          const core = new THREE.Mesh(
            new THREE.BoxGeometry(0.14, 0.14, 0.3),
            palette.register(new THREE.MeshBasicMaterial(), "--text-primary")
          );
          const halo = new THREE.Mesh(
            new THREE.SphereGeometry(0.18, 10, 8),
            palette.register(
              new THREE.MeshBasicMaterial({ transparent: true, opacity: 0.34 }),
              name
            )
          );
          pktGroup.add(core);
          pktGroup.add(halo);
          scene.add(pktGroup);
          packets.push({
            obj: pktGroup,
            curve,
            t: (index * 0.19 + s * 0.5) % 1,
            speed: edge.is_backup ? 0.17 : 0.33,
            reverse: s === 1,
          });
        }
      }
    });

    function placePackets() {
      packets.forEach((p) => {
        const u = p.reverse ? 1 - p.t : p.t;
        p.curve.getPointAt(u, p.obj.position);
        p.curve.getTangentAt(u, tangent);
        if (p.reverse) tangent.negate();
        p.obj.lookAt(p.obj.position.clone().add(tangent));
      });
    }
    placePackets();

    // ---- Rendering & Label Anti-Collision ----
    const projected = new THREE.Vector3();
    function render() {
      camera.position.set(
        view.radius * Math.sin(view.phi) * Math.sin(view.theta),
        view.radius * Math.cos(view.phi),
        view.radius * Math.sin(view.phi) * Math.cos(view.theta)
      );
      camera.lookAt(-0.8, 0.35, 0);
      renderer.render(scene, camera);
      placeLabels();
    }

    function placeLabels() {
      const boxes = labels.map((label) => {
        projected.copy(label.group.position);
        projected.y += label.offsetY;
        projected.project(camera);
        return {
          ...label,
          depth: projected.z,
          x: Math.round(
            clamp(
              (projected.x * 0.5 + 0.5) * dom.clientWidth,
              label.width / 2,
              dom.clientWidth - label.width / 2
            )
          ),
          y: Math.round((-projected.y * 0.5 + 0.5) * dom.clientHeight),
        };
      });
      boxes.sort((a, b) => a.depth - b.depth);
      const placed = [];
      boxes.forEach((box) => {
        box.el.hidden = box.depth > 1;
        if (box.el.hidden) return;
        const overlaps = (other) =>
          Math.abs(box.x - other.x) < (box.width + other.width) / 2 &&
          Math.abs(box.y - other.y) < box.height;
        for (let hit = placed.find(overlaps); hit; hit = placed.find(overlaps)) {
          box.y = hit.y - box.height - 2;
        }
        placed.push(box);
        box.el.style.transform =
          "translate(" + box.x + "px, " + box.y + "px) translate(-50%, -50%)";
      });
    }

    const canRender = () => onScreen && !document.hidden;
    const isAnimating = () => autoOrbit || animatePackets;

    function frame(now) {
      rafId = 0;
      const dt = lastTime ? Math.min((now - lastTime) / 1000, 0.1) : 0;
      lastTime = now;
      if (autoOrbit) {
        view.theta += dt * 0.11;
        animatables.forEach((item) => {
          item.obj.rotation[item.axis] += dt * item.speed;
        });
      }
      if (animatePackets) {
        packets.forEach((p) => {
          p.t = (p.t + p.speed * dt) % 1;
        });
        placePackets();
      }
      render();
      if (isAnimating()) requestRender();
      else lastTime = 0;
    }

    function requestRender() {
      if (!rafId && canRender()) rafId = window.requestAnimationFrame(frame);
    }

    function pauseOrResume() {
      if (canRender()) {
        requestRender();
      } else {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
        lastTime = 0;
      }
    }

    // ---- Accessible Controls (Buttons + Keyboard + Pointer) ----
    function syncToggles() {
      const states = { orbit: autoOrbit, packets: animatePackets };
      Object.entries(states).forEach(([name, value]) => {
        const btn = document.querySelector('[data-3d="' + name + '"]');
        if (btn) btn.setAttribute("aria-pressed", String(value));
      });
    }

    function rotate(dTheta, dPhi) {
      autoOrbit = false;
      view.theta += dTheta;
      view.phi = clamp(view.phi + dPhi, LIMITS.phiMin, LIMITS.phiMax);
      syncToggles();
      requestRender();
    }

    function zoom(delta) {
      view.radius = clamp(view.radius + delta, LIMITS.radiusMin, LIMITS.radiusMax);
      requestRender();
    }

    const actions = {
      "zoom-in": () => zoom(-ZOOM_STEP),
      "zoom-out": () => zoom(ZOOM_STEP),
      left: () => rotate(-ROTATE_STEP, 0),
      right: () => rotate(ROTATE_STEP, 0),
      up: () => rotate(0, -ROTATE_STEP),
      down: () => rotate(0, ROTATE_STEP),
      orbit: () => {
        autoOrbit = !autoOrbit;
        syncToggles();
        requestRender();
      },
      packets: () => {
        animatePackets = !animatePackets;
        syncToggles();
        requestRender();
      },
      reset: () => {
        Object.assign(view, HOME);
        requestRender();
      },
    };
    document.querySelectorAll("[data-3d]").forEach((btn) => {
      on(btn, "click", actions[btn.getAttribute("data-3d")]);
    });

    const keys = {
      "+": "zoom-in",
      "=": "zoom-in",
      "-": "zoom-out",
      _: "zoom-out",
      ArrowLeft: "left",
      ArrowRight: "right",
      ArrowUp: "up",
      ArrowDown: "down",
    };
    on(stage, "keydown", (ev) => {
      if (ev.ctrlKey || ev.metaKey || ev.altKey || !Object.hasOwn(keys, ev.key)) return;
      ev.preventDefault();
      actions[keys[ev.key]]();
    });

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let drag = null;

    function pickNodeId(ev) {
      const rect = dom.getBoundingClientRect();
      pointer.set(
        ((ev.clientX - rect.left) / rect.width) * 2 - 1,
        -((ev.clientY - rect.top) / rect.height) * 2 + 1
      );
      raycaster.setFromCamera(pointer, camera);
      const hit = raycaster.intersectObjects(pickable, false)[0];
      return hit ? hit.object.userData.nodeId : null;
    }

    function setHovered(nodeId) {
      if (nodeId !== hoveredId) {
        if (hoveredId && nodesById.has(hoveredId)) {
          nodesById.get(hoveredId).userData.setHighlighted(false);
        }
        if (nodeId && nodesById.has(nodeId)) {
          nodesById.get(nodeId).userData.setHighlighted(true);
        }
        hoveredId = nodeId;
        requestRender();
      }
      dom.style.cursor = nodeId ? "pointer" : "grab";
    }

    on(dom, "pointerdown", (ev) => {
      if (ev.button !== 0) return;
      drag = { x: ev.clientX, y: ev.clientY, moved: false };
      dom.setPointerCapture(ev.pointerId);
    });
    on(dom, "pointermove", (ev) => {
      if (!drag) {
        setHovered(pickNodeId(ev));
        return;
      }
      const dx = ev.clientX - drag.x;
      const dy = ev.clientY - drag.y;
      if (!drag.moved && Math.abs(dx) + Math.abs(dy) <= 4) return;
      drag = { x: ev.clientX, y: ev.clientY, moved: true };
      dom.style.cursor = "grabbing";
      rotate(-dx * 0.007, -dy * 0.007);
    });
    on(dom, "pointerup", (ev) => {
      const wasClick = drag && !drag.moved;
      drag = null;
      const id = pickNodeId(ev);
      setHovered(id);
      if (wasClick && id) inspectNode(id);
    });
    on(dom, "pointercancel", () => {
      drag = null;
    });
    on(dom, "pointerleave", () => {
      if (!drag) setHovered(null);
    });
    on(
      dom,
      "wheel",
      (ev) => {
        if (document.activeElement !== stage) return;
        ev.preventDefault();
        zoom(ev.deltaY * 0.01);
      },
      { passive: false }
    );

    // ---- Lifecycle & Resource Disposal ----
    const resizeObserver = new ResizeObserver(() => {
      const width = stage.clientWidth;
      const height = stage.clientHeight;
      if (!width || !height) return;
      camera.aspect = width / height;
      camera.fov = camera.aspect < 1.4 ? 62 : 45;
      camera.updateProjectionMatrix();
      renderer.setSize(width, height, false);
      requestRender();
    });
    resizeObserver.observe(stage);
    const visibility = new IntersectionObserver((entries) => {
      onScreen = entries[entries.length - 1].isIntersecting;
      pauseOrResume();
    });
    visibility.observe(stage);
    on(document, "visibilitychange", pauseOrResume);
    on(document, "detona:theme", applyTheme);
    on(reducedMotion, "change", (ev) => {
      if (!ev.matches) return;
      autoOrbit = false;
      animatePackets = false;
      syncToggles();
    });

    applyTheme();
    syncToggles();

    return function dispose() {
      window.cancelAnimationFrame(rafId);
      listeners.abort();
      resizeObserver.disconnect();
      visibility.disconnect();
      scene.traverse((obj) => {
        if (obj.geometry) obj.geometry.dispose();
        if (obj.material) {
          if (Array.isArray(obj.material)) obj.material.forEach((m) => m.dispose());
          else obj.material.dispose();
        }
      });
      renderer.dispose();
      renderer.forceContextLoss();
      dom.remove();
      labelLayer.replaceChildren();
    };
  }

  function unmount() {
    mountToken += 1;
    if (mounted && mounted.dispose) mounted.dispose();
    mounted = null;
  }

  async function mount(stage) {
    unmount();
    const ticket = mountToken;
    mounted = { stage, dispose: null };

    if (!window.THREE) {
      showFallback(stage, "3D view unavailable. Use the node list and links table below.");
      return;
    }
    let graph;
    try {
      const resp = await fetch(stage.dataset.topologyUrl);
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      graph = await resp.json();
    } catch (err) {
      if (ticket === mountToken) showFallback(stage, "Could not load topology data. " + err.message);
      return;
    }
    if (ticket !== mountToken) return;

    let renderer;
    try {
      renderer = new window.THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch (_) {
      showFallback(stage, "This browser has no WebGL. Use the node list and links table below.");
      return;
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    mounted.dispose = buildScene(window.THREE, stage, graph, renderer);
  }

  function sync() {
    const stage = document.getElementById("vpn-3d-stage");
    if (!stage) unmount();
    else if (!mounted || mounted.stage !== stage) mount(stage);
  }

  document.addEventListener("DOMContentLoaded", sync);
  document.addEventListener("htmx:afterSwap", sync);
})();
