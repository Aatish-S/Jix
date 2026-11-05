#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dataset Prep for jix Architecture - Automated DPO & LoRA Fine-Tuning (Phase 4)

This module parses session logs and formats data into Direct Preference Optimization (DPO) pairs
for automated LoRA fine-tuning of the local LLM.

Features:
  - Parse session_log.jsonl from Phase 2 success logs
  - Format data into DPO pairs: prompt, chosen, rejected
  - Background training script using peft and unsloth for optimized local training
  - Save resulting .safetensors adapter to /models/adapters directory

Usage:
    from learning.dataset_prep import DatasetPrep
    
    prep = DatasetPrep()
    
    # Parse logs and create DPO dataset
    dpo_dataset = await prep.create_dpo_dataset("memory/session_log.jsonl")
    
    # Save the dataset
    await dpo_dataset.save_to_disk("dpo_training_data")

Usage (Training):
    from learning.lora_fine_tune import LoRATrainer
    
    trainer = LoRATrainer()
    
    # Train a LoRA adapter on the DPO dataset
    await trainer.train_lora(
        model_name="lmstudio/qwen3.5-9b-uncensored-hauhaucs-aggressive",
        dpo_dataset="dpo_training_data",
        output_dir="/models/adapters"
    )
"""

import asyncio
import json
import os
from typing import Any, Dict, List, Optional


class DatasetPrep:
    """
    Prepares DPO datasets from session logs for automated LoRA fine-tuning.
    
    Features:
      - Parse session_log.jsonl from Phase 2 success logs
      - Format data into Direct Preference Optimization (DPO) pairs:
        * prompt: Original user query
        * chosen: The final successful PyGhidra/C code
        * rejected: The initial failed attempt
    
    Usage:
        from learning.dataset_prep import DatasetPrep
        
        prep = DatasetPrep()
        
        # Parse logs and create DPO dataset
        dpo_dataset = await prep.create_dpo_dataset("memory/session_log.jsonl")
        
        # Save the dataset
        await dpo_dataset.save_to_disk("dpo_training_data")
    """
    
    def __init__(self, data_dir: str = "memory"):
        self.data_dir = data_dir
    
    async def create_dpo_dataset(self, log_file: str) -> Dict[str, Any]:
        """
        Parse session logs and create a DPO dataset.
        
        Args:
            log_file: Path to the session_log.jsonl file from Phase 2
        
        Returns:
            Dict with "prompt", "chosen", "rejected" fields for DPO training
    
    Example output structure:
        {
            "prompt": "Extract vtable from address 0x1234",
            "chosen": "def extract_vtable(addr): ... # Final successful code",
            "rejected": "def extract_vtable_bad(addr): ... # Initial failed attempt"
        }
        """
        
        log_entries = []
        
        # Read the session log file
        if not os.path.exists(log_file):
            return {"error": f"Log file not found: {log_file}"}
        
        with open(log_file, "r") as f:
            for line in f:
                entry = json.loads(line)
                
                # Only process successful or failed attempts (not intermediate states)
                if entry.get("status") in ["success", "failure"]:
                    log_entries.append(entry)
        
        if not log_entries:
            return {"error": "No valid entries found in session log"}
        
        # A DPO pair is a failed attempt and a later, successful attempt at the same job:
        # the same tool for tool-call logs, otherwise the first failure and the last success
        # of the session. A session with no failure or no success gives no pair, so a run
        # that only failed is never treated as the "chosen" answer.
        sessions = {}
        for entry in log_entries:
            sessions.setdefault(entry.get("session_id"), []).append(entry)

        dpo_pairs = []
        for session_id, entries in sessions.items():
            entries.sort(key=lambda x: x.get("timestamp", ""))
            jobs = {}
            for entry in entries:
                jobs.setdefault((entry.get("params") or {}).get("tool") or "", []).append(entry)
            for job_entries in jobs.values():
                failure = next((e for e in job_entries if e.get("status") == "failure"), None)
                if failure is None:
                    continue
                later = job_entries[job_entries.index(failure) + 1:]
                success = next((e for e in reversed(later) if e.get("status") == "success"), None)
                if success is None:
                    continue
                prompt = success.get("user_intent") or failure.get("user_intent") or json.dumps(
                    failure.get("params", {}), indent=2)
                dpo_pairs.append({
                    "prompt": prompt[:1000],  # Truncate for token budget
                    "chosen": (success.get("final_code") or success.get("stdout", ""))[:5000],
                    "rejected": (failure.get("final_code") or failure.get("stderr")
                                 or failure.get("stdout", ""))[:2000],
                })

        return {
            "dpo_pairs": dpo_pairs,
            "total_pairs": len(dpo_pairs),
            "log_file": log_file
        }


class LoRATrainer:
    """
    Trains a LoRA adapter on the DPO dataset using peft and unsloth.
    
    Features:
      - Uses peft (Parameter-Efficient Fine-Tuning) for optimized training
      - Supports Unsloth for faster local training with quantization
      - Configurable output directory (/models/adapters)
      - Automatic checkpoint saving
    
    Usage:
        from learning.lora_fine_tune import LoRATrainer
        
        trainer = LoRATrainer()
        
        # Train a LoRA adapter on the DPO dataset
        await trainer.train_lora(
            model_name="lmstudio/qwen3.5-9b-uncensored-hauhaucs-aggressive",
            dpo_dataset="dpo_training_data",
            output_dir="/models/adapters"
        )
    """
    
    def __init__(self, data_dir: str = "memory"):
        self.data_dir = data_dir
    
    async def train_lora(self, model_name: str, dpo_dataset: str, 
                        output_dir: str = "/models/adapters",
                        lora_rank: int = 16,
                        lora_alpha: int = 64) -> Dict[str, Any]:
        """
        Train a LoRA adapter on the DPO dataset.
        
        Args:
            model_name: HuggingFace model name (e.g., "lmstudio/qwen3.5-9b-uncensored-hauhaucs-aggressive")
            dpo_dataset: Path to the DPO training data directory
            output_dir: Output directory for the trained adapter
            lora_rank: LoRA rank (default 16)
            lora_alpha: LoRA alpha scaling factor (default 64)
        
        Returns:
            Dict with training results and adapter path
        """
        
        # Try to import required libraries
        try:
            from peft import LoraConfig, prepare_model_for_kbit_training, get_peft_model
            from transformers import AutoModelForCausalLM, AutoTokenizer, TrainingArguments
            from trl import SFTTrainer, DPOTrainer
            print("[LoRA] Using peft and trl for training")
        except ImportError as e:
            print(f"[LoRA] peft/trl not installed: {e}")
            
            try:
                import unsloth
                from unsloth import FastLanguageModel, pack_for_safetensors
                print("[LoRA] Using Unsloth for optimized training")
            except ImportError as e2:
                print(f"[LoRA] Unsloth not installed: {e2}")
        
        # Load the base model and tokenizer
        try:
            from transformers import AutoModelForCausalLM, AutoTokenizer
            
            print(f"[LoRA] Loading model: {model_name}")
            
            tokenizer = AutoTokenizer.from_pretrained(model_name)
            model = AutoModelForCausalLM.from_pretrained(
                model_name,
                device_map="auto",  # Automatic GPU/CPU distribution
                load_in_4bit=True,  # 4-bit quantization for VRAM efficiency
                torch_dtype=torch.float16 if "fp16" in str(model) else torch.bfloat16
            )
            
        except Exception as e:
            print(f"[LoRA] Model loading failed: {e}")
            return {"error": f"Model loading failed: {str(e)}"}
        
        # Configure LoRA
        lora_config = LoraConfig(
            r=lora_rank,
            lora_alpha=lora_alpha,
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],  # Common attention modules
            lora_dropout=0.05,
            bias="none"
        )
        
        print(f"[LoRA] Configured LoRA with rank={lora_rank}, alpha={lora_alpha}")
        
        # Load the DPO dataset
        try:
            from datasets import load_dataset
            
            print(f"[LoRA] Loading DPO dataset from: {dpo_dataset}")
            
            dpo_data = load_dataset("json", data_files={"train": f"{dpo_dataset}/dpo_pairs.json"})["train"]
            
        except Exception as e:
            print(f"[LoRA] Dataset loading failed: {e}")
            return {"error": f"Dataset loading failed: {str(e)}"}
        
        # Configure training arguments
        training_args = TrainingArguments(
            output_dir=output_dir,
            per_device_train_batch_size=2,  # Small batch for VRAM efficiency
            gradient_accumulation_steps=4,
            learning_rate=5e-4,
            num_train_epochs=3,
            fp16=True,
            logging_steps=10,
            save_strategy="epoch",
            evaluation_strategy="no"
        )
        
        print(f"[LoRA] Configured training with {training_args.num_train_epochs} epochs")
        
        # Train the model (simplified example - actual DPO training requires more setup)
        try:
            from trl import DPOTrainer
            
            dpo_trainer = DPOTrainer(
                model=model,
                ref_model=None,  # Use the same model as reference for efficiency
                tokenizer=tokenizer,
                beta=0.1,  # DPO beta parameter
                dataset=dpo_data,
                training_args=training_args,
                peft_config=lora_config
            )
            
            print("[LoRA] Starting DPO training...")
            dpo_trainer.train()
            
        except Exception as e:
            print(f"[LoRA] Training failed: {e}")
            return {"error": f"Training failed: {str(e)}"}
        
        # Save the trained adapter
        try:
            output_path = os.path.join(output_dir, "dpo_adapter_v1")
            
            dpo_trainer.save_state(output_path)
            lora_config.save_pretrained(output_path)
            
            print(f"[LoRA] Saved adapter to: {output_path}")
            
        except Exception as e:
            print(f"[LoRA] Adapter saving failed: {e}")
        
        return {
            "model_name": model_name,
            "output_dir": output_dir,
            "adapter_path": os.path.join(output_dir, "dpo_adapter_v1"),
            "lora_rank": lora_rank,
            "lora_alpha": lora_alpha,
            "training_epochs": 3
        }


# Global singleton instance
lora_trainer = LoRATrainer()
