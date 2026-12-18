import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { LockItAssistant } from '../LockItAssistant';
import * as api from '../../services/api';

vi.mock('../../services/api', async () => {
  const actual = await vi.importActual<typeof import('../../services/api')>('../../services/api');
  return {
    ...actual,
    sendChatMessage: vi.fn(),
  };
});

describe('LockItAssistant', () => {
  beforeEach(() => {
    vi.mocked(api.sendChatMessage).mockReset();
  });

  it('preserves API suggested questions when closing and reopening the drawer', async () => {
    const user = userEvent.setup();
    vi.mocked(api.sendChatMessage).mockResolvedValueOnce({
      reply: 'Always verify the main domain name.',
      suggested_questions: ['Custom server follow-up question?'],
      used_ai: false,
      model: null,
    });

    render(<LockItAssistant latestScan={null} />);

    await user.click(screen.getByRole('button', { name: /ask lock-it safety assistant/i }));
    const input = screen.getByLabelText(/ask lock-it assistant a question/i);
    await user.type(input, 'Is HTTPS safe?');
    await user.click(screen.getByRole('button', { name: /send message/i }));

    expect(await screen.findByText('Custom server follow-up question?')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /close lock-it assistant/i }));
    await user.click(screen.getByRole('button', { name: /ask lock-it safety assistant/i }));

    expect(screen.getByText('Custom server follow-up question?')).toBeInTheDocument();
  });

  it('rolls back the failed message and restores it to the input on error', async () => {
    const user = userEvent.setup();
    vi.mocked(api.sendChatMessage).mockRejectedValueOnce(new api.ApiError('Server busy', 429));

    render(<LockItAssistant latestScan={null} />);

    await user.click(screen.getByRole('button', { name: /ask lock-it safety assistant/i }));
    const input = screen.getByLabelText(/ask lock-it assistant a question/i);
    await user.type(input, 'My retry question');
    await user.click(screen.getByRole('button', { name: /send message/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Server busy');
    await waitFor(() => {
      expect(input).toHaveValue('My retry question');
    });
    expect(screen.queryByText('My retry question')).not.toBeInTheDocument();
  });
});
