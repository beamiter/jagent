"""Offline next-action evaluation adapter for an existing Qwen3 checkpoint.

Read only the synthetic eval_decisions generator's JSONL on stdin. Write one
Ollama-shaped envelope per case on stdout. Responses are data and are never run.
"""
import json
import os
import sys
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate key")
    return fields


def assistant_message(content, native):
    """Translate a single Qwen tool wrapper. A malformed reply stays plain
    text, so the native decoder cannot credit it with a call. No repair,
    coercion or extraction of a preferred call from a list.
    """
    message = {"role": "assistant", "content": content}
    opening, closing = "<tool_call>", "</tool_call>"
    if not native or content.count(opening) != 1 or content.count(closing) != 1:
        return message
    before, _, rest = content.partition(opening)
    raw, end, after = rest.partition(closing)
    if not end or after.strip():
        return message
    try:
        call = json.loads(raw, object_pairs_hook=unique_fields)
        if not isinstance(call, dict) or set(call) != {"name", "arguments"}:
            return message
        if not isinstance(call["name"], str) or not isinstance(call["arguments"], dict):
            return message
        # Reject non-finite numbers and unmatched surrogate escapes.
        json.dumps(call, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except ValueError:
        return message
    message["content"] = before
    message["tool_calls"] = [{"function": call}]
    return message


def load_checkpoint(checkpoint, model_class, torch):
    """Use one CUDA device by default. Allow an explicit weight placement
    budget for local machines that need to keep some weights on the CPU.
    """
    kwargs = dict(
        local_files_only=True,
        use_safetensors=True,
        torch_dtype=torch.bfloat16,
        attn_implementation="sdpa",
    )
    gpu_gib = os.environ.get("JAGENT_EVAL_GPU_GIB")
    if gpu_gib is None:
        return model_class.from_pretrained(checkpoint, device_map={"": "cuda:0"}, **kwargs)

    limit = int(gpu_gib)
    if limit <= 0:
        raise ValueError("JAGENT_EVAL_GPU_GIB must be positive")
    from accelerate import dispatch_model, infer_auto_device_map

    model = model_class.from_pretrained(checkpoint, low_cpu_mem_usage=True, **kwargs)
    devices = infer_auto_device_map(
        model,
        max_memory={0: f"{limit}GiB", "cpu": "16GiB"},
        no_split_module_classes=["Qwen3DecoderLayer"],
    )
    if "disk" in devices.values() or 0 not in devices.values():
        raise ValueError("Need GPU and host memory for this checkpoint")
    cpu = tuple(name + "." for name, device in devices.items() if device == "cpu")
    # Pinned host weights reduce transfer time on each generated token.
    # This leaves the model dtype, inputs and greedy decoder unchanged.
    host_weights = {}
    remaining = 5 * 1024**3
    for name, tensor in model.state_dict().items():
        if name.startswith(cpu):
            if tensor.nbytes <= remaining:
                tensor = tensor.pin_memory()
                remaining -= tensor.nbytes
            host_weights[name] = tensor
    return dispatch_model(
        model, device_map=devices, state_dict=host_weights, skip_keys=["past_key_values"]
    )


def main():
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_dir():
        raise SystemExit("Supply a local Qwen3 model directory")
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    checkpoint = Path(sys.argv[1])
    torch.manual_seed(0)
    tokenizer = AutoTokenizer.from_pretrained(checkpoint, local_files_only=True)
    model = load_checkpoint(checkpoint, AutoModelForCausalLM, torch).eval()
    eos = model.generation_config.eos_token_id
    stop_ids = [eos] if isinstance(eos, int) else eos
    for line in sys.stdin:
        case = json.loads(line)
        ids = tokenizer.apply_chat_template(
            case["messages"],
            tools=case.get("tools"),
            add_generation_prompt=True,
            enable_thinking=False,
            tokenize=True,
            return_tensors="pt",
        ).to(model.device)
        prompt_tokens = ids.shape[1]
        with torch.inference_mode():
            result = model.generate(
                ids,
                attention_mask=torch.ones_like(ids),
                do_sample=False,
                max_new_tokens=128,
                temperature=None,
                top_p=None,
                top_k=None,
            )
        answer = result[0, prompt_tokens:].tolist()
        content = tokenizer.decode(answer, skip_special_tokens=True)
        response = {
            "case": case["case"],
            "message": assistant_message(content, "tools" in case),
            "done": True,
            "done_reason": "stop" if answer and answer[-1] in stop_ids else "length",
            "prompt_eval_count": prompt_tokens,
            "eval_count": len(answer),
        }
        print(json.dumps(response, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
