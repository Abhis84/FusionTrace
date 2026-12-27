import { useEffect, useRef, useState } from 'react'
import * as THREE from 'three'
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js'

export type Graph3DNode = {
  id: string
  label: string
  color: string
  degree: number
  source_type: string
  artifact_type: string
  evidence_id: string
  source_reference: string
  timestamp: string | null
}

export type Graph3DEdge = {
  id: string
  source: string
  target: string
  confidence_score: number
}

function canUseWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas')
    return Boolean(canvas.getContext('webgl2') || canvas.getContext('webgl'))
  } catch {
    return false
  }
}

/**
 * Ambient rotating 3D telemetry mesh rendered via Three.js for auth & dashboard visuals.
 */
export function ForensicAmbient3D({ className = '' }: { className?: string }) {
  const hostRef = useRef<HTMLDivElement>(null)
  const [fallback, setFallback] = useState(false)

  useEffect(() => {
    const host = hostRef.current
    if (!host || !canUseWebGL()) {
      setFallback(true)
      return
    }
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const scene = new THREE.Scene()
    const width = Math.max(host.clientWidth, 240)
    const height = Math.max(host.clientHeight, 180)
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 100)
    camera.position.set(0, 0.6, 5.4)

    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'low-power' })
    } catch {
      setFallback(true)
      return
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setSize(width, height)
    host.appendChild(renderer.domElement)

    const group = new THREE.Group()
    scene.add(group)

    // Wireframe forensic lattice
    const icoGeo = new THREE.IcosahedronGeometry(1.75, 1)
    const wireGeo = new THREE.WireframeGeometry(icoGeo)
    const wireMat = new THREE.LineBasicMaterial({ color: 0x3dd1d2, transparent: true, opacity: 0.24 })
    const wire = new THREE.LineSegments(wireGeo, wireMat)
    group.add(wire)

    // Inner core mesh
    const innerGeo = new THREE.IcosahedronGeometry(0.95, 0)
    const innerWireGeo = new THREE.WireframeGeometry(innerGeo)
    const innerMat = new THREE.LineBasicMaterial({ color: 0x5d9ff5, transparent: true, opacity: 0.34 })
    const inner = new THREE.LineSegments(innerWireGeo, innerMat)
    group.add(inner)

    // Node points sitting on outer vertices
    const posAttr = icoGeo.getAttribute('position')
    const ptsMat = new THREE.PointsMaterial({ color: 0x6ee7e7, size: 0.08, transparent: true, opacity: 0.85 })
    const pts = new THREE.Points(icoGeo, ptsMat)
    group.add(pts)

    // Subtle orbiting ring
    const ringGeo = new THREE.TorusGeometry(2.35, 0.012, 8, 96)
    const ringMat = new THREE.MeshBasicMaterial({ color: 0x4c94f0, transparent: true, opacity: 0.26 })
    const ring = new THREE.Mesh(ringGeo, ringMat)
    ring.rotation.x = Math.PI * 0.38
    group.add(ring)

    let pointerX = 0
    let pointerY = 0
    const onMove = (e: PointerEvent) => {
      const rect = host.getBoundingClientRect()
      pointerX = ((e.clientX - rect.left) / Math.max(rect.width, 1) - 0.5) * 0.6
      pointerY = ((e.clientY - rect.top) / Math.max(rect.height, 1) - 0.5) * 0.4
    }
    host.addEventListener('pointermove', onMove)

    const ro = new ResizeObserver(() => {
      const w = Math.max(host.clientWidth, 120)
      const h = Math.max(host.clientHeight, 120)
      camera.aspect = w / h
      camera.updateProjectionMatrix()
      renderer.setSize(w, h)
    })
    ro.observe(host)

    let rafId = 0
    const renderFrame = () => {
      if (!reduced) {
        group.rotation.y += 0.0028
        inner.rotation.x -= 0.0042
        inner.rotation.y -= 0.0025
        ring.rotation.z += 0.0014
        group.rotation.x += (pointerY - group.rotation.x) * 0.03
        group.rotation.z += (pointerX * 0.25 - group.rotation.z) * 0.03
      }
      renderer.render(scene, camera)
      if (!reduced && posAttr.count >= 0) {
        rafId = window.requestAnimationFrame(renderFrame)
      }
    }
    renderFrame()

    return () => {
      window.cancelAnimationFrame(rafId)
      ro.disconnect()
      host.removeEventListener('pointermove', onMove)
      icoGeo.dispose()
      wireGeo.dispose()
      wireMat.dispose()
      innerGeo.dispose()
      innerWireGeo.dispose()
      innerMat.dispose()
      ptsMat.dispose()
      ringGeo.dispose()
      ringMat.dispose()
      renderer.dispose()
      if (renderer.domElement.parentNode === host) {
        host.removeChild(renderer.domElement)
      }
    }
  }, [])

  if (fallback) return null
  return <div ref={hostRef} className={className} aria-hidden="true" />
}

/**
 * Interactive Three.js 3D topology rendering actual correlated case nodes & edges.
 */
export function EvidenceGraph3D({
  nodes,
  edges,
  onSelectNode,
}: {
  nodes: Graph3DNode[]
  edges: Graph3DEdge[]
  onSelectNode: (nodeId: string) => void
}) {
  const hostRef = useRef<HTMLDivElement>(null)
  const selectRef = useRef(onSelectNode)
  selectRef.current = onSelectNode
  const [webglError, setWebglError] = useState(false)

  useEffect(() => {
    const host = hostRef.current
    if (!host || !canUseWebGL()) {
      setWebglError(true)
      return
    }
    const scene = new THREE.Scene()
    const width = Math.max(host.clientWidth, 320)
    const height = Math.max(host.clientHeight, 320)
    const camera = new THREE.PerspectiveCamera(50, width / height, 0.1, 200)
    camera.position.set(0, 3.5, 11)

    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true })
    } catch {
      setWebglError(true)
      return
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setSize(width, height)
    host.appendChild(renderer.domElement)

    const controls = new OrbitControls(camera, renderer.domElement)
    controls.enableDamping = true
    controls.dampingFactor = 0.08
    controls.minDistance = 4
    controls.maxDistance = 30

    scene.add(new THREE.AmbientLight(0xdbeafe, 0.75))
    const keyLight = new THREE.DirectionalLight(0x47d4d5, 1.2)
    keyLight.position.set(6, 10, 8)
    scene.add(keyLight)

    // Group nodes deterministically into 3D rings by source type
    const lanes = ['browser', 'disk', 'memory', 'network', 'mobile']
    const positions = new Map<string, THREE.Vector3>()
    const disposables: { dispose: () => void }[] = []
    const meshes: THREE.Mesh[] = []

    const laneTotals = new Map<string, number>()
    nodes.forEach((n) => laneTotals.set(n.source_type, (laneTotals.get(n.source_type) ?? 0) + 1))
    const laneIndex = new Map<string, number>()

    nodes.forEach((node) => {
      const li = lanes.indexOf(node.source_type)
      const x = ((li >= 0 ? li : 2) - 2) * 2.7
      const total = laneTotals.get(node.source_type) ?? 1
      const idx = laneIndex.get(node.source_type) ?? 0
      laneIndex.set(node.source_type, idx + 1)
      const angle = (idx / Math.max(total, 1)) * Math.PI * 2
      const radius = total > 1 ? 1.8 : 0
      const pos = new THREE.Vector3(x, Math.sin(angle) * radius, Math.cos(angle) * radius)
      positions.set(node.id, pos)

      const geo = new THREE.SphereGeometry(0.28 + Math.min(node.degree, 6) * 0.05, 20, 20)
      const mat = new THREE.MeshStandardMaterial({
        color: new THREE.Color(node.color || '#38bdf8'),
        emissive: new THREE.Color(node.color || '#38bdf8'),
        emissiveIntensity: 0.25,
        roughness: 0.35,
        metalness: 0.2,
      })
      const mesh = new THREE.Mesh(geo, mat)
      mesh.position.copy(pos)
      mesh.userData = { nodeId: node.id }
      scene.add(mesh)
      meshes.push(mesh)
      disposables.push(geo, mat)
    })

    edges.forEach((edge) => {
      const p1 = positions.get(edge.source)
      const p2 = positions.get(edge.target)
      if (!p1 || !p2) return
      const lineGeo = new THREE.BufferGeometry().setFromPoints([p1, p2])
      const lineMat = new THREE.LineBasicMaterial({
        color: edge.confidence_score >= 0.85 ? 0x3dd1d2 : edge.confidence_score >= 0.55 ? 0x5d9ff5 : 0xe6b66d,
        transparent: true,
        opacity: Math.max(0.35, edge.confidence_score),
      })
      scene.add(new THREE.Line(lineGeo, lineMat))
      disposables.push(lineGeo, lineMat)
    })

    const grid = new THREE.GridHelper(18, 18, 0x22384c, 0x162433)
    grid.position.y = -3.0
    scene.add(grid)
    disposables.push(grid.geometry as THREE.BufferGeometry, grid.material as THREE.Material)

    const raycaster = new THREE.Raycaster()
    const mouse = new THREE.Vector2()
    const onClick = (e: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect()
      mouse.x = ((e.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1
      mouse.y = -((e.clientY - rect.top) / Math.max(rect.height, 1)) * 2 + 1
      raycaster.setFromCamera(mouse, camera)
      const hits = raycaster.intersectObjects(meshes, false)
      if (hits.length > 0) {
        const nid = hits[0].object.userData?.nodeId
        if (typeof nid === 'string') selectRef.current(nid)
      }
    }
    renderer.domElement.addEventListener('click', onClick)

    const ro = new ResizeObserver(() => {
      const w = Math.max(host.clientWidth, 120)
      const h = Math.max(host.clientHeight, 120)
      camera.aspect = w / h
      camera.updateProjectionMatrix()
      renderer.setSize(w, h)
    })
    ro.observe(host)

    let rafId = 0
    const animate = () => {
      controls.update()
      renderer.render(scene, camera)
      rafId = window.requestAnimationFrame(animate)
    }
    animate()

    return () => {
      window.cancelAnimationFrame(rafId)
      ro.disconnect()
      renderer.domElement.removeEventListener('click', onClick)
      controls.dispose()
      disposables.forEach((d) => d.dispose())
      renderer.dispose()
      if (renderer.domElement.parentNode === host) {
        host.removeChild(renderer.domElement)
      }
    }
  }, [nodes, edges])

  if (webglError) {
    return <div className="graph-honest-empty"><div><strong>WebGL 3D view unavailable</strong><span>Switch back to 2D React Flow view.</span></div></div>
  }
  return <div ref={hostRef} className="absolute inset-0 cursor-grab active:cursor-grabbing" />
}
