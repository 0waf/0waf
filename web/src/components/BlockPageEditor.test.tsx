import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { BlockPageEditor } from './BlockPageEditor';
import { defaultBlockPagePages } from '../lib/blockPage';

describe('BlockPageEditor default templates', () => {
  it('fills all three scenes with the built-in defaults', () => {
    const onPagesChange = vi.fn();
    render(
      <BlockPageEditor
        scope="site"
        mode="custom"
        pages={{ default: '', ban: '', cc: '' }}
        onPagesChange={onPagesChange}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: '填入全部默认模板' }));
    expect(onPagesChange).toHaveBeenCalledWith(defaultBlockPagePages());
  });

  it('asks before overwriting existing scene content', () => {
    const onPagesChange = vi.fn();
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(
      <BlockPageEditor
        scope="global"
        pages={{ default: '<h1>custom</h1>', ban: '', cc: '' }}
        enabled={false}
        onPagesChange={onPagesChange}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: '填入全部默认模板' }));
    expect(confirm).toHaveBeenCalled();
    expect(onPagesChange).not.toHaveBeenCalled();
    confirm.mockReturnValue(true);
    fireEvent.click(screen.getByRole('button', { name: '填入全部默认模板' }));
    expect(onPagesChange).toHaveBeenCalledWith(defaultBlockPagePages());
    confirm.mockRestore();
  });
});
