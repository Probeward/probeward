import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import CommunityLinks from './CommunityLinks.vue'
import { COMMUNITY_LINKS } from '@/lib/communityLinks'

describe('CommunityLinks', () => {
  it('links the documentation, support, Reddit and Discord in a new tab', () => {
    const w = mount(CommunityLinks, { props: { variant: 'inline' } })
    const anchors = w.findAll('a')
    expect(anchors.map((a) => a.text())).toEqual([
      'Documentation',
      'Paid support',
      'Reddit',
      'Discord',
    ])
    expect(anchors.map((a) => a.attributes('href'))).toEqual(COMMUNITY_LINKS.map((l) => l.href))
    for (const a of anchors) {
      expect(a.attributes('target')).toBe('_blank')
      expect(a.attributes('rel')).toBe('noopener noreferrer')
    }
  })

  it('keeps the names for screen readers and tooltips when the sidebar is collapsed', () => {
    const w = mount(CommunityLinks, { props: { variant: 'sidebar', collapsed: true } })
    const docs = w.get('[data-testid="community-docs"]')
    expect(docs.attributes('title')).toBe('Documentation')
    expect(docs.get('.sr-only').text()).toBe('Documentation')
  })
})
