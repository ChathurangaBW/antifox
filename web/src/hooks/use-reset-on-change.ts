"use client";

import * as React from "react";

// useResetOnChange runs `reset` during render when `key` changes, using the
// state-adjustment pattern recommended by React instead of an effect that
// exists only to watch dependencies:
// https://react.dev/learn/you-might-not-need-an-effect#adjusting-some-state-when-a-prop-changes
// Pass a value-stable key (for example a joined string), not a fresh object.
export function useResetOnChange<T>(key: T, reset: () => void) {
  const [previous, setPrevious] = React.useState(key);
  if (!Object.is(previous, key)) {
    setPrevious(key);
    reset();
  }
}
