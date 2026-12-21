import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import { Overview } from './views/Overview'
import { DatasetImport } from './views/DatasetImport'
import { Findings } from './views/Findings'
import { AttackPaths } from './views/AttackPaths'
import { Reports } from './views/Reports'

export default function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/import" element={<DatasetImport />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/paths" element={<AttackPaths />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="*" element={<p className="state state-error">Page not found.</p>} />
        </Routes>
      </Layout>
    </BrowserRouter>
  )
}