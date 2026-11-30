/** Enter selects an IME candidate; only a non-composing Enter submits. */
export function shouldSubmitChatOnEnter(event: {
  key: string
  shiftKey: boolean
  nativeEvent: { isComposing?: boolean; keyCode?: number }
}): boolean {
  return event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229
}
