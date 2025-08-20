import React from 'react';
import { Routes, Route } from 'react-router-dom';
import Layout from './components/layout/Layout';
import DashboardPage from './pages/DashboardPage';
import NewTargetPage from './pages/NewTargetPage';
import NewScanPage from './pages/NewScanPage';
import ScanDetailPage from './pages/ScanDetailPage';

function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/targets/new" element={<NewTargetPage />} />
        <Route path="/scans/new/:targetId" element={<NewScanPage />} />
        <Route path="/scans/:scanId" element={<ScanDetailPage />} />
      </Routes>
    </Layout>
  );
}

export default App;