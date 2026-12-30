import { useEffect, useRef, type RefObject } from 'react'
import gsap from 'gsap'
import LocomotiveScroll from 'locomotive-scroll'

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined') return false
  if (document.documentElement.getAttribute('data-reduce-motion') === 'true') return true
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

/**
 * Initializes Locomotive Scroll v5 (Lenis-backed) for smooth workspace scrolling.
 * Excludes interactive canvases (React Flow / Three.js), scrollable tables, and side navs.
 */
export function useLocomotiveScroll(routeKey: string) {
  const scrollRef = useRef<LocomotiveScroll | null>(null)

  useEffect(() => {
    if (prefersReducedMotion()) return
    const instance = new LocomotiveScroll({
      lenisOptions: {
        lerp: 0.085,
        duration: 1.0,
        smoothWheel: true,
        prevent: (node) => Boolean(node.closest('.react-flow, .table-scroll, .side-nav, pre, textarea, select, canvas')),
      },
    })
    scrollRef.current = instance
    return () => {
      instance.destroy()
      scrollRef.current = null
    }
  }, [])

  useEffect(() => {
    const instance = scrollRef.current
    if (!instance) return
    const timer = window.setTimeout(() => {
      instance.scrollTo(0, { immediate: true })
      instance.resize()
    }, 60)
    return () => window.clearTimeout(timer)
  }, [routeKey])

  return scrollRef
}

/**
 * Runs a crisp, subtle GSAP staggered entrance animation inside containerRef.
 * Properly reverts inline transforms/opacity on cleanup and respects reduced motion.
 */
export function useGsapReveal(containerRef: RefObject<HTMLElement | null>, deps: unknown[] = [], selector = '.gsap-reveal') {
  useEffect(() => {
    const el = containerRef.current
    if (!el || prefersReducedMotion()) return
    const ctx = gsap.context(() => {
      const targets = el.querySelectorAll(selector)
      if (!targets.length) return
      gsap.fromTo(
        targets,
        { opacity: 0, y: 14 },
        {
          opacity: 1,
          y: 0,
          duration: 0.45,
          stagger: 0.04,
          ease: 'power2.out',
          clearProps: 'transform,opacity',
        },
      )
    }, el)
    return () => ctx.revert()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
}
