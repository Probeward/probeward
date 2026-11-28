import { createPinia } from 'pinia'
import { createApp } from 'vue'
import App from './App.vue'
import { router } from './router'
import { useThemeStore } from './stores/theme'
import './assets/tokens.css'
import './assets/app.css'

const app = createApp(App)
app.use(createPinia())
useThemeStore().init()
app.use(router)
app.mount('#app')
