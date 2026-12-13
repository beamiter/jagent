"""Check the offline adapter with the standard library only."""
import os
import unittest
from unittest.mock import Mock, patch

from local_qwen import assistant_message, load_checkpoint


class ToolWrapperTests(unittest.TestCase):
    call = '<tool_call>\n{"name":"run","arguments":{"command":"pwd"}}\n</tool_call>'

    def test_native_preserves_the_preamble_and_unmodified_call(self):
        message = assistant_message("visible note\n" + self.call + "\n", True)
        self.assertEqual(message["content"], "visible note\n")
        self.assertEqual(
            message["tool_calls"],
            [{"function": {"name": "run", "arguments": {"command": "pwd"}}}],
        )

    def test_text_never_interprets_tool_wrappers(self):
        message = assistant_message(self.call, False)
        self.assertEqual(message, {"role": "assistant", "content": self.call})

    def test_invalid_calls_are_never_repaired(self):
        for content in (
            self.call + self.call,
            self.call + "trailing text",
            self.call.removesuffix("</tool_call>"),
            self.call.replace('"command":', '"command":"other","command":'),
            self.call.replace('"pwd"', "NaN"),
            self.call.replace('"pwd"', r'"\ud800"'),
            self.call.replace('"name":', '"extra":0,"name":'),
            self.call.replace('{"command":"pwd"}', '"pwd"'),
        ):
            with self.subTest(content=content):
                message = assistant_message(content, True)
                self.assertEqual(message, {"role": "assistant", "content": content})


class PlacementTests(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    def test_default_load_is_local_and_single_device(self):
        loader, torch = Mock(), Mock()
        load_checkpoint("sample", loader, torch)
        loader.from_pretrained.assert_called_once_with(
            "sample",
            local_files_only=True,
            use_safetensors=True,
            torch_dtype=torch.bfloat16,
            attn_implementation="sdpa",
            device_map={"": "cuda:0"},
        )

    @patch.dict(os.environ, {"JAGENT_EVAL_GPU_GIB": "0"})
    def test_invalid_budget_fails_before_load(self):
        loader = Mock()
        with self.assertRaises(ValueError):
            load_checkpoint("sample", loader, Mock())
        loader.from_pretrained.assert_not_called()

    @patch.dict(os.environ, {"JAGENT_EVAL_GPU_GIB": "12"})
    def test_only_cpu_weights_are_offloaded_with_a_fixed_pin_limit(self):
        gpu, first, second = Mock(), Mock(nbytes=5 * 1024**3), Mock(nbytes=1)
        first.pin_memory.return_value.nbytes = first.nbytes
        loader, accelerate = Mock(), Mock()
        model = loader.from_pretrained.return_value
        model.state_dict.return_value = {"layer.10.x": gpu, "layer.1.x": first, "head.y": second}
        devices = {"layer.10": 0, "layer.1": "cpu", "head": "cpu"}
        accelerate.infer_auto_device_map.return_value = devices
        with patch.dict("sys.modules", {"accelerate": accelerate}):
            load_checkpoint("sample", loader, Mock())
        gpu.pin_memory.assert_not_called()
        first.pin_memory.assert_called_once_with()
        second.pin_memory.assert_not_called()
        accelerate.dispatch_model.assert_called_once_with(
            model,
            device_map=devices,
            state_dict={"layer.1.x": first.pin_memory.return_value, "head.y": second},
            skip_keys=["past_key_values"],
        )
