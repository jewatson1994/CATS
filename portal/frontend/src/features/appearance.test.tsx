import {fireEvent, render, screen} from '@testing-library/react';
import {expect, it} from 'vitest';
import {Page} from './appearance';

it('returns to Appearance after saving the selected theme and shows confirmation', () => {
  const data = {csrf_token: 'test', themes: {cats: 'Default', blue: 'Blue'}};
  const {unmount} = render(<Page data={data}/>);
  fireEvent.click(screen.getByRole('radio', {name: 'Blue'}));
  const form = screen.getByRole('button', {name: 'Save theme'}).closest('form')!;
  const body = new FormData(form);
  expect(body.get('next_path')).toBe('/account/appearance');
  expect(body.get('theme')).toBe('blue');
  unmount();
  render(<Page data={{...data, saved: true, current_user: {theme: 'blue'}}}/>);
  expect(screen.getByRole('radio', {name: 'Blue'})).toBeChecked();
  expect(screen.getByRole('status')).toHaveTextContent('Saved successfully.');
});
