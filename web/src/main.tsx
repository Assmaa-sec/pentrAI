import React, { lazy, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'

const PlatformAdmin = lazy(() => import('./PlatformAdmin'))
const admin = /^\/admin\/?$/.test(window.location.pathname)

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>{admin
    ? <Suspense fallback={<main className="main" role="status">Loading Developer Console…</main>}><PlatformAdmin /></Suspense>
    : <App />}</React.StrictMode>,
)
