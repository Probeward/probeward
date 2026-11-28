import js from '@eslint/js'
import type { Linter } from 'eslint'
import prettierSkipFormatting from '@vue/eslint-config-prettier/skip-formatting'
import { defineConfigWithVueTs, vueTsConfigs } from '@vue/eslint-config-typescript'
import pluginVue from 'eslint-plugin-vue'
import globals from 'globals'

const config: Linter.Config[] = defineConfigWithVueTs(
  {
    name: 'probeward/ignores',
    ignores: [
      'dist/**',
      'node_modules/**',
      'playwright-report/**',
      'test-results/**',
      'src/api/schema.d.ts',
    ],
  },
  js.configs.recommended,
  pluginVue.configs['flat/recommended'],
  vueTsConfigs.recommended,
  {
    name: 'probeward/app',
    files: ['**/*.{ts,mts,vue,js,mjs}'],
    languageOptions: { globals: { ...globals.browser } },
    rules: {
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      'vue/multi-word-component-names': 'off',
    },
  },
  {
    name: 'probeward/node',
    files: ['*.config.ts', 'scripts/**', 'e2e/**', 'dev/**'],
    languageOptions: { globals: { ...globals.node } },
  },
  prettierSkipFormatting,
) as Linter.Config[]

export default config
