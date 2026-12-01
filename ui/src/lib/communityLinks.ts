/** Where people find the documentation, paid support and the community. One list, so the login page
 * and the sidebar cannot drift apart. */
export interface CommunityLink {
  key: 'docs' | 'support' | 'reddit' | 'discord'
  label: string
  href: string
}

export const COMMUNITY_LINKS: readonly CommunityLink[] = [
  { key: 'docs', label: 'Documentation', href: 'https://probeward.github.io/probeward/' },
  { key: 'support', label: 'Paid support', href: 'https://probeward.app' },
  { key: 'reddit', label: 'Reddit', href: 'https://www.reddit.com/r/Probeward' },
  {
    key: 'discord',
    label: 'Discord',
    href: 'https://discord.com/oauth2/authorize?client_id=1577213315380154511&permissions=84992&scope=bot',
  },
]
