import { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { UrlInputPanel } from '../UrlInputPanel';
import type { AnalysisMode } from '../../types/analysis';

function Harness({ error = null }: { error?: string | null }) {
  const [mode, setMode] = useState<AnalysisMode>('url');
  const [url, setUrl] = useState('');
  const [adText, setAdText] = useState('');
  const [adUrl, setAdUrl] = useState('');
  const [adImage, setAdImage] = useState<File | null>(null);

  return (
    <UrlInputPanel
      mode={mode}
      onModeChange={setMode}
      url={url}
      onUrlChange={setUrl}
      onSubmitUrl={vi.fn()}
      adText={adText}
      onAdTextChange={setAdText}
      adUrl={adUrl}
      onAdUrlChange={setAdUrl}
      adImage={adImage}
      onAdImageChange={setAdImage}
      onSubmitAd={vi.fn()}
      loading={false}
      error={error}
      samples={[]}
      adSamples={[]}
    />
  );
}

describe('UrlInputPanel', () => {
  it('supports WAI-ARIA tab semantics and arrow-key navigation', async () => {
    const user = userEvent.setup();
    render(<Harness />);

    const urlTab = screen.getByRole('tab', { name: /check a website link/i });
    const adTab = screen.getByRole('tab', { name: /check an ad or message/i });

    expect(urlTab).toHaveAttribute('aria-selected', 'true');
    expect(urlTab).toHaveAttribute('aria-controls', 'panel-url');
    expect(screen.getByRole('tabpanel')).toHaveAttribute('id', 'panel-url');

    urlTab.focus();
    await user.keyboard('{ArrowRight}');

    expect(adTab).toHaveAttribute('aria-selected', 'true');
    expect(adTab).toHaveFocus();
    expect(screen.getByRole('tabpanel')).toHaveAttribute('id', 'panel-advertisement');
  });

  it('clears ad file validation errors when switching back to the URL tab', async () => {
    const user = userEvent.setup({ applyAccept: false });
    const { container } = render(<Harness />);

    await user.click(screen.getByRole('tab', { name: /check an ad or message/i }));

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const badFile = new File(['<html></html>'], 'evil.html', { type: 'text/html' });
    await user.upload(fileInput, badFile);

    expect(screen.getByRole('alert')).toHaveTextContent(/png, jpg, or webp/i);

    await user.click(screen.getByRole('tab', { name: /check a website link/i }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
