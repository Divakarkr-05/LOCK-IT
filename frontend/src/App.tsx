import { useState } from 'react';
import { LockItAssistant } from './components/LockItAssistant';
import { HomePage } from './pages/HomePage';
import type { AnalyzeResponse } from './types/analysis';

export function App() {
  const [latestScan, setLatestScan] = useState<AnalyzeResponse | null>(null);

  return (
    <>
      <HomePage onScanComplete={setLatestScan} />
      <LockItAssistant latestScan={latestScan} />
    </>
  );
}

export default App;
