"""Translate between (label, value) option pairs and CustomTkinter menus."""

from __future__ import annotations


class OptionMap:
    def __init__(self, options: list[tuple[str, str]]) -> None:
        self.options = list(options)
        self.labels = [label for label, _value in self.options]
        self._label_to_value = {label: value for label, value in self.options}
        self._value_to_label = {value: label for label, value in self.options}

    def label_for(self, value: str, default: str | None = None) -> str:
        if value in self._value_to_label:
            return self._value_to_label[value]
        if default is not None:
            return default
        return self.labels[0] if self.labels else ""

    def value_for(self, label: str, default: str | None = None) -> str | None:
        if label in self._label_to_value:
            return self._label_to_value[label]
        return default

    def set_menu(self, menu, value: str) -> None:
        label = self.label_for(value)
        if label:
            menu.set(label)

    def reconfigure(self, menu, options: list[tuple[str, str]], value: str) -> None:
        self.options = list(options)
        self.labels = [label for label, _value in self.options]
        self._label_to_value = {label: value for label, value in self.options}
        self._value_to_label = {value: label for label, value in self.options}
        menu.configure(values=self.labels)
        self.set_menu(menu, value)
