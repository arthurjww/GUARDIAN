"""
GUARDIAN AI - BERTimbau Trainer
================================

Treina modelos BERTimbau separados para:
- Corpo de e-mail/texto: Models/email_bert/0.1, 0.2, ...
- Texto extraído de PDF: Models/pdf_bert/0.1, 0.2, ...

Também mantém um arquivo current.json em cada família de modelo, apontando para
qual versão está ativa.

Requisitos:
    pip install torch transformers scikit-learn pymupdf

Exemplos:
    python bertimbau_trainer.py train-email --db guardian.db --epochs 3
    python bertimbau_trainer.py train-pdf --db guardian.db --extract-pdf-text --epochs 3
    python bertimbau_trainer.py list-models
    python bertimbau_trainer.py predict-text --family email_bert --text "Sua conta será bloqueada..."
    python bertimbau_trainer.py set-current --family email_bert --version 0.2
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    import pymupdf as fitz  # PyMuPDF
except Exception:  # pragma: no cover
    fitz = None


# ==========================================================
# CONFIGURAÇÕES
# ==========================================================

DEFAULT_DB_PATH = os.getenv("GUARDIAN_DB_PATH", "guardian.db")
DEFAULT_MODELS_DIR = os.getenv("GUARDIAN_MODELS_DIR", "Models")
DEFAULT_BASE_MODEL = os.getenv(
    "GUARDIAN_BERTIMBAU_MODEL",
    "neuralmind/bert-base-portuguese-cased",
)


def require_ml_dependencies() -> Dict[str, Any]:
    """Importa dependências pesadas apenas quando treino/inferência for usado."""
    missing = []

    try:
        import torch  # type: ignore
    except Exception:
        torch = None
        missing.append("torch")

    try:
        from transformers import (  # type: ignore
            AutoModelForSequenceClassification,
            AutoTokenizer,
            Trainer,
            TrainingArguments,
        )
    except Exception:
        AutoModelForSequenceClassification = None
        AutoTokenizer = None
        Trainer = None
        TrainingArguments = None
        missing.append("transformers")

    if missing:
        raise RuntimeError(
            "Dependências ausentes: " + ", ".join(missing) +
            ". Instale com: pip install torch transformers scikit-learn pymupdf"
        )

    return {
        "torch": torch,
        "AutoModelForSequenceClassification": AutoModelForSequenceClassification,
        "AutoTokenizer": AutoTokenizer,
        "Trainer": Trainer,
        "TrainingArguments": TrainingArguments,
    }


def require_sklearn_dependencies() -> Dict[str, Any]:
    try:
        from sklearn.metrics import accuracy_score, precision_recall_fscore_support  # type: ignore
        from sklearn.model_selection import train_test_split  # type: ignore
    except Exception as exc:
        raise RuntimeError(
            "scikit-learn não está instalado. Instale com: pip install scikit-learn"
        ) from exc

    return {
        "accuracy_score": accuracy_score,
        "precision_recall_fscore_support": precision_recall_fscore_support,
        "train_test_split": train_test_split,
    }

LABEL_TO_ID = {
    "legitimate": 0,
    "scam": 1,
}

ID_TO_LABEL = {
    0: "legitimate",
    1: "scam",
}

MODEL_FAMILIES = {
    "email_bert": "Modelo para corpo de e-mail, SMS e textos curtos.",
    "pdf_bert": "Modelo para texto extraído de PDF.",
}

# Cache em memória para não recarregar centenas de MB a cada e-mail analisado.
_MODEL_RUNTIME_CACHE: Dict[str, Tuple[Any, Any]] = {}


# ==========================================================
# UTILITÁRIOS
# ==========================================================

def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def clean_text(text: str) -> str:
    """Limpeza leve. Não remove demais para não destruir sinais de golpe."""
    if not text:
        return ""

    text = text.replace("\x00", " ")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def connect_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_training_review_columns(conn: sqlite3.Connection) -> None:
    """Mantém o treinador compatível com bancos criados antes do sistema de review."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(training_samples)").fetchall()}

    if "review_status" not in columns:
        conn.execute("ALTER TABLE training_samples ADD COLUMN review_status TEXT DEFAULT 'pending'")
    if "use_for_training" not in columns:
        conn.execute("ALTER TABLE training_samples ADD COLUMN use_for_training INTEGER DEFAULT 1")

    conn.execute("""
        UPDATE training_samples
        SET review_status = CASE
            WHEN reviewed = 1 AND (review_status IS NULL OR review_status = 'pending') THEN 'approved'
            WHEN review_status IS NULL THEN 'pending'
            ELSE review_status
        END
    """)
    conn.execute("UPDATE training_samples SET use_for_training = 1 WHERE use_for_training IS NULL")
    conn.commit()


def ensure_models_dir(models_dir: str | Path) -> Path:
    root = Path(models_dir)
    root.mkdir(parents=True, exist_ok=True)

    for family in MODEL_FAMILIES:
        (root / family).mkdir(parents=True, exist_ok=True)

    return root


def parse_version_name(name: str) -> Optional[Tuple[int, int]]:
    match = re.fullmatch(r"(\d+)\.(\d+)", name.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def version_tuple_to_str(version: Tuple[int, int]) -> str:
    return f"{version[0]}.{version[1]}"


def list_versions(models_dir: str | Path, family: str) -> List[str]:
    family_dir = Path(models_dir) / family
    if not family_dir.exists():
        return []

    versions = []
    for item in family_dir.iterdir():
        if item.is_dir() and parse_version_name(item.name):
            versions.append(item.name)

    versions.sort(key=lambda v: parse_version_name(v) or (0, 0))
    return versions


def next_version(models_dir: str | Path, family: str) -> str:
    versions = list_versions(models_dir, family)
    if not versions:
        return "0.1"

    major, minor = parse_version_name(versions[-1]) or (0, 0)
    return f"{major}.{minor + 1}"


def model_family_dir(models_dir: str | Path, family: str) -> Path:
    if family not in MODEL_FAMILIES:
        raise ValueError(f"Família inválida: {family}. Use: {', '.join(MODEL_FAMILIES)}")
    return Path(models_dir) / family


def model_version_dir(models_dir: str | Path, family: str, version: str) -> Path:
    parsed = parse_version_name(version)
    if not parsed:
        raise ValueError("Versão inválida. Use formato x.x, por exemplo: 0.1 ou 0.2")
    return model_family_dir(models_dir, family) / version


def current_json_path(models_dir: str | Path, family: str) -> Path:
    return model_family_dir(models_dir, family) / "current.json"


def set_current_model(models_dir: str | Path, family: str, version: str) -> Dict[str, Any]:
    version_dir = model_version_dir(models_dir, family, version)
    if not version_dir.exists():
        raise FileNotFoundError(f"Modelo não encontrado: {version_dir}")

    payload = {
        "family": family,
        "version": version,
        "path": str(version_dir),
        "updated_at": now_iso(),
    }

    path = current_json_path(models_dir, family)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def get_current_model(models_dir: str | Path, family: str) -> Optional[Dict[str, Any]]:
    path = current_json_path(models_dir, family)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def softmax_probabilities(logits: Any, torch_module: Any) -> List[float]:
    probs = torch_module.softmax(logits, dim=-1)
    return probs.detach().cpu().numpy().tolist()[0]


# ==========================================================
# DATASET
# ==========================================================

@dataclass
class TextSample:
    sample_id: int
    text: str
    label: str
    source: str

    @property
    def label_id(self) -> int:
        return LABEL_TO_ID[self.label]


class GuardianTextDataset:
    def __init__(
        self,
        samples: Sequence[TextSample],
        tokenizer: Any,
        max_length: int = 256,
        stride: int = 64,
    ) -> None:
        self.items: List[Dict[str, Any]] = []

        for sample in samples:
            text = clean_text(sample.text)
            if not text:
                continue

            encoded = tokenizer(
                text,
                truncation=True,
                max_length=max_length,
                stride=stride,
                return_overflowing_tokens=True,
                padding="max_length",
            )

            total_chunks = len(encoded["input_ids"])

            for chunk_index in range(total_chunks):
                self.items.append({
                    "input_ids": encoded["input_ids"][chunk_index],
                    "attention_mask": encoded["attention_mask"][chunk_index],
                    "labels": sample.label_id,
                    "sample_id": sample.sample_id,
                    "source": sample.source,
                    "chunk_index": chunk_index,
                })

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, index: int) -> Dict[str, Any]:
        import torch

        item = self.items[index]
        return {
            "input_ids": torch.tensor(item["input_ids"], dtype=torch.long),
            "attention_mask": torch.tensor(item["attention_mask"], dtype=torch.long),
            "labels": torch.tensor(item["labels"], dtype=torch.long),
        }


# ==========================================================
# LEITURA DO BANCO
# ==========================================================

def load_email_text_samples(db_path: str) -> List[TextSample]:
    """
    Carrega textos de training_texts.

    Usa apenas labels binárias no início:
    - legitimate
    - scam

    O label unknown é ignorado no treinamento, mas pode ser usado depois na inferência
    quando a confiança ficar baixa.
    """
    conn = connect_db(db_path)
    ensure_training_review_columns(conn)
    cur = conn.cursor()

    cur.execute(
        """
        SELECT
            ts.id AS sample_id,
            ts.label AS label,
            tt.text AS text,
            COALESCE(tt.text_type, 'training_text') AS source
        FROM training_texts tt
        JOIN training_samples ts ON ts.id = tt.sample_id
        WHERE ts.label IN ('legitimate', 'scam')
          AND COALESCE(ts.review_status, 'pending') = 'approved'
          AND COALESCE(ts.use_for_training, 1) = 1
          AND tt.text IS NOT NULL
          AND TRIM(tt.text) != ''
        """
    )

    rows = cur.fetchall()
    conn.close()

    return [
        TextSample(
            sample_id=int(row["sample_id"]),
            label=str(row["label"]),
            text=str(row["text"]),
            source=str(row["source"]),
        )
        for row in rows
    ]


def extract_text_from_pdf_file(file_path: str) -> str:
    if fitz is None:
        raise RuntimeError(
            "PyMuPDF não está instalado. Instale com: pip install pymupdf"
        )

    path = Path(file_path)
    if not path.exists():
        return ""

    texts: List[str] = []

    with fitz.open(str(path)) as doc:
        for page in doc:
            page_text = page.get_text("text") or ""
            if page_text.strip():
                texts.append(page_text)

    return clean_text("\n".join(texts))


def update_pdf_extracted_text(db_path: str, pdf_id: int, extracted_text: str) -> None:
    conn = connect_db(db_path)
    cur = conn.cursor()

    cur.execute(
        """
        UPDATE training_pdfs
        SET extracted_text = ?
        WHERE id = ?
        """,
        (extracted_text, pdf_id),
    )

    conn.commit()
    conn.close()


def load_pdf_text_samples(db_path: str, extract_missing: bool = False) -> List[TextSample]:
    conn = connect_db(db_path)
    ensure_training_review_columns(conn)
    cur = conn.cursor()

    cur.execute(
        """
        SELECT
            tp.id AS pdf_id,
            ts.id AS sample_id,
            ts.label AS label,
            tp.filename AS filename,
            tp.file_path AS file_path,
            tp.extracted_text AS extracted_text
        FROM training_pdfs tp
        JOIN training_samples ts ON ts.id = tp.sample_id
        WHERE ts.label IN ('legitimate', 'scam')
          AND COALESCE(ts.review_status, 'pending') = 'approved'
          AND COALESCE(ts.use_for_training, 1) = 1
        """
    )

    rows = cur.fetchall()
    conn.close()

    samples: List[TextSample] = []

    for row in rows:
        text = clean_text(row["extracted_text"] or "")

        if not text and extract_missing:
            text = extract_text_from_pdf_file(row["file_path"] or "")
            if text:
                update_pdf_extracted_text(db_path, int(row["pdf_id"]), text)

        if not text:
            continue

        samples.append(
            TextSample(
                sample_id=int(row["sample_id"]),
                label=str(row["label"]),
                text=text,
                source=f"pdf:{row['filename']}",
            )
        )

    return samples


# ==========================================================
# TREINAMENTO
# ==========================================================

def compute_metrics(eval_prediction: Any) -> Dict[str, float]:
    deps = require_sklearn_dependencies()
    accuracy_score = deps["accuracy_score"]
    precision_recall_fscore_support = deps["precision_recall_fscore_support"]

    logits, labels = eval_prediction
    predictions = logits.argmax(axis=-1)

    precision, recall, f1, _ = precision_recall_fscore_support(
        labels,
        predictions,
        average="binary",
        zero_division=0,
    )

    acc = accuracy_score(labels, predictions)

    return {
        "accuracy": float(acc),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
    }


def split_samples(samples: List[TextSample], test_size: float = 0.2) -> Tuple[List[TextSample], List[TextSample]]:
    if len(samples) < 4:
        raise ValueError(
            "Poucas amostras para treinar. Recomendo no mínimo 20, "
            "mas o script exige pelo menos 4 para conseguir separar treino/validação."
        )

    labels = [sample.label_id for sample in samples]

    # Stratify só funciona se cada classe tiver pelo menos 2 exemplos.
    counts = {label_id: labels.count(label_id) for label_id in set(labels)}
    stratify = labels if all(total >= 2 for total in counts.values()) else None

    train_test_split = require_sklearn_dependencies()["train_test_split"]

    train_samples, eval_samples = train_test_split(
        samples,
        test_size=test_size,
        random_state=42,
        shuffle=True,
        stratify=stratify,
    )

    return list(train_samples), list(eval_samples)


def save_model_metadata(
    output_dir: Path,
    *,
    family: str,
    version: str,
    base_model: str,
    db_path: str,
    total_samples: int,
    train_samples: int,
    eval_samples: int,
    max_length: int,
    stride: int,
    epochs: float,
    metrics: Optional[Dict[str, Any]],
) -> None:
    metadata = {
        "family": family,
        "version": version,
        "base_model": base_model,
        "labels": ID_TO_LABEL,
        "db_path": db_path,
        "total_samples": total_samples,
        "train_samples": train_samples,
        "eval_samples": eval_samples,
        "max_length": max_length,
        "stride": stride,
        "epochs": epochs,
        "metrics": metrics or {},
        "created_at": now_iso(),
    }

    (output_dir / "guardian_model.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def train_text_classifier(
    *,
    family: str,
    samples: List[TextSample],
    db_path: str,
    models_dir: str,
    base_model: str,
    version: Optional[str],
    epochs: float,
    batch_size: int,
    learning_rate: float,
    max_length: int,
    stride: int,
    test_size: float,
    set_current: bool,
) -> Dict[str, Any]:
    if family not in MODEL_FAMILIES:
        raise ValueError(f"Família inválida: {family}")

    deps = require_ml_dependencies()
    AutoTokenizer = deps["AutoTokenizer"]
    AutoModelForSequenceClassification = deps["AutoModelForSequenceClassification"]
    Trainer = deps["Trainer"]
    TrainingArguments = deps["TrainingArguments"]

    models_root = ensure_models_dir(models_dir)

    version = version or next_version(models_root, family)
    output_dir = model_version_dir(models_root, family, version)

    if output_dir.exists():
        raise FileExistsError(
            f"A versão {version} já existe em {output_dir}. "
            "Use outra versão ou apague a pasta antiga."
        )

    train_samples, eval_samples = split_samples(samples, test_size=test_size)

    tokenizer = AutoTokenizer.from_pretrained(base_model)

    train_dataset = GuardianTextDataset(
        train_samples,
        tokenizer=tokenizer,
        max_length=max_length,
        stride=stride,
    )

    eval_dataset = GuardianTextDataset(
        eval_samples,
        tokenizer=tokenizer,
        max_length=max_length,
        stride=stride,
    )

    if len(train_dataset) == 0 or len(eval_dataset) == 0:
        raise ValueError("Dataset final ficou vazio após tokenização.")

    model = AutoModelForSequenceClassification.from_pretrained(
        base_model,
        num_labels=2,
        id2label=ID_TO_LABEL,
        label2id=LABEL_TO_ID,
    )

    temp_output_dir = output_dir.with_name(output_dir.name + "_training_tmp")
    if temp_output_dir.exists():
        shutil.rmtree(temp_output_dir)

    training_kwargs = dict(
        output_dir=str(temp_output_dir),
        save_strategy="epoch",
        logging_strategy="steps",
        logging_steps=25,
        learning_rate=learning_rate,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        num_train_epochs=epochs,
        weight_decay=0.01,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        save_total_limit=2,
        report_to="none",
    )

    try:
        args = TrainingArguments(eval_strategy="epoch", **training_kwargs)
    except TypeError:
        # Compatibilidade com versões antigas do transformers.
        args = TrainingArguments(evaluation_strategy="epoch", **training_kwargs)

    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=train_dataset,
        eval_dataset=eval_dataset,
        tokenizer=tokenizer,
        compute_metrics=compute_metrics,
    )

    trainer.train()
    metrics = trainer.evaluate()

    output_dir.mkdir(parents=True, exist_ok=False)

    trainer.save_model(str(output_dir))
    tokenizer.save_pretrained(str(output_dir))

    save_model_metadata(
        output_dir,
        family=family,
        version=version,
        base_model=base_model,
        db_path=db_path,
        total_samples=len(samples),
        train_samples=len(train_samples),
        eval_samples=len(eval_samples),
        max_length=max_length,
        stride=stride,
        epochs=epochs,
        metrics=metrics,
    )

    if temp_output_dir.exists():
        shutil.rmtree(temp_output_dir)

    current_payload = None
    if set_current:
        current_payload = set_current_model(models_root, family, version)

    return {
        "family": family,
        "version": version,
        "path": str(output_dir),
        "current": current_payload,
        "metrics": metrics,
        "total_samples": len(samples),
        "train_samples": len(train_samples),
        "eval_samples": len(eval_samples),
        "train_chunks": len(train_dataset),
        "eval_chunks": len(eval_dataset),
    }


# ==========================================================
# INFERÊNCIA
# ==========================================================

def load_model_for_prediction(models_dir: str, family: str, version: Optional[str] = None) -> Tuple[Any, Any, Path]:
    ensure_models_dir(models_dir)

    if version is None:
        current = get_current_model(models_dir, family)
        if not current:
            raise FileNotFoundError(
                f"Nenhum modelo atual definido para {family}. "
                "Treine um modelo ou use set-current."
            )
        if current.get("enabled", True) is False:
            raise RuntimeError(f"O modelo atual de {family} está desativado.")
        version = current["version"]

    path = model_version_dir(models_dir, family, version)
    if not path.exists():
        raise FileNotFoundError(f"Modelo não encontrado: {path}")

    cache_key = str(path.resolve())
    cached = _MODEL_RUNTIME_CACHE.get(cache_key)
    if cached is not None:
        tokenizer, model = cached
        return tokenizer, model, path

    deps = require_ml_dependencies()
    AutoTokenizer = deps["AutoTokenizer"]
    AutoModelForSequenceClassification = deps["AutoModelForSequenceClassification"]

    tokenizer = AutoTokenizer.from_pretrained(str(path))
    model = AutoModelForSequenceClassification.from_pretrained(str(path))
    model.eval()

    _MODEL_RUNTIME_CACHE[cache_key] = (tokenizer, model)
    return tokenizer, model, path


def predict_text(
    *,
    text: str,
    family: str,
    models_dir: str,
    version: Optional[str] = None,
    max_length: int = 256,
    stride: int = 64,
) -> Dict[str, Any]:
    cleaned_text = clean_text(text)
    if not cleaned_text:
        raise ValueError("Texto vazio para inferência.")

    deps = require_ml_dependencies()
    torch_module = deps["torch"]
    tokenizer, model, model_path = load_model_for_prediction(models_dir, family, version)

    encoded = tokenizer(
        cleaned_text,
        truncation=True,
        max_length=max_length,
        stride=stride,
        return_overflowing_tokens=True,
        padding="max_length",
        return_tensors="pt",
    )

    chunk_scores: List[Dict[str, Any]] = []

    with torch_module.no_grad():
        for index in range(encoded["input_ids"].shape[0]):
            inputs = {
                "input_ids": encoded["input_ids"][index].unsqueeze(0),
                "attention_mask": encoded["attention_mask"][index].unsqueeze(0),
            }
            output = model(**inputs)
            probs = softmax_probabilities(output.logits, torch_module)
            chunk_scores.append({
                "chunk": index,
                "legitimate_probability": float(probs[0]),
                "scam_probability": float(probs[1]),
            })

    if not chunk_scores:
        raise RuntimeError("O tokenizer não gerou trechos para inferência.")

    scam_scores = [item["scam_probability"] for item in chunk_scores]
    avg_scam = sum(scam_scores) / len(scam_scores)
    max_scam = max(scam_scores)

    # Para golpes, um trecho muito suspeito importa bastante.
    final_scam_probability = (max_scam * 0.6) + (avg_scam * 0.4)

    if final_scam_probability >= 0.70:
        classification = "scam"
    elif final_scam_probability <= 0.30:
        classification = "legitimate"
    else:
        classification = "unknown"

    return {
        "family": family,
        "model_path": str(model_path),
        "classification": classification,
        "scam_probability": round(final_scam_probability, 6),
        "legitimate_probability": round(1 - final_scam_probability, 6),
        "chunks": chunk_scores,
    }


# ==========================================================
# CLI
# ==========================================================

def command_train_email(args: argparse.Namespace) -> None:
    samples = load_email_text_samples(args.db)

    result = train_text_classifier(
        family="email_bert",
        samples=samples,
        db_path=args.db,
        models_dir=args.models_dir,
        base_model=args.base_model,
        version=args.version,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        stride=args.stride,
        test_size=args.test_size,
        set_current=not args.no_set_current,
    )

    print(json.dumps(result, indent=2, ensure_ascii=False))


def command_train_pdf(args: argparse.Namespace) -> None:
    samples = load_pdf_text_samples(args.db, extract_missing=args.extract_pdf_text)

    result = train_text_classifier(
        family="pdf_bert",
        samples=samples,
        db_path=args.db,
        models_dir=args.models_dir,
        base_model=args.base_model,
        version=args.version,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        stride=args.stride,
        test_size=args.test_size,
        set_current=not args.no_set_current,
    )

    print(json.dumps(result, indent=2, ensure_ascii=False))


def command_list_models(args: argparse.Namespace) -> None:
    root = ensure_models_dir(args.models_dir)
    payload: Dict[str, Any] = {}

    for family in MODEL_FAMILIES:
        payload[family] = {
            "description": MODEL_FAMILIES[family],
            "versions": list_versions(root, family),
            "current": get_current_model(root, family),
        }

    print(json.dumps(payload, indent=2, ensure_ascii=False))


def command_set_current(args: argparse.Namespace) -> None:
    ensure_models_dir(args.models_dir)
    result = set_current_model(args.models_dir, args.family, args.version)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def command_predict_text(args: argparse.Namespace) -> None:
    result = predict_text(
        text=args.text,
        family=args.family,
        models_dir=args.models_dir,
        version=args.version,
        max_length=args.max_length,
        stride=args.stride,
    )

    print(json.dumps(result, indent=2, ensure_ascii=False))


def add_training_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=DEFAULT_DB_PATH, help="Caminho do guardian.db")
    parser.add_argument("--models-dir", default=DEFAULT_MODELS_DIR, help="Diretório base dos modelos")
    parser.add_argument("--base-model", default=DEFAULT_BASE_MODEL, help="Modelo base do Hugging Face")
    parser.add_argument("--version", default=None, help="Versão manual, ex: 0.1. Se vazio, gera a próxima.")
    parser.add_argument("--epochs", type=float, default=3.0)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--stride", type=int, default=64)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--no-set-current", action="store_true", help="Não define o modelo treinado como atual")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GUARDIAN AI - Treinador BERTimbau")
    sub = parser.add_subparsers(dest="command", required=True)

    train_email = sub.add_parser("train-email", help="Treina modelo para corpo de e-mail/texto")
    add_training_args(train_email)
    train_email.set_defaults(func=command_train_email)

    train_pdf = sub.add_parser("train-pdf", help="Treina modelo para texto de PDF")
    add_training_args(train_pdf)
    train_pdf.add_argument(
        "--extract-pdf-text",
        action="store_true",
        help="Extrai texto dos PDFs com PyMuPDF quando extracted_text estiver vazio",
    )
    train_pdf.set_defaults(func=command_train_pdf)

    list_models = sub.add_parser("list-models", help="Lista versões e modelos atuais")
    list_models.add_argument("--models-dir", default=DEFAULT_MODELS_DIR)
    list_models.set_defaults(func=command_list_models)

    set_current = sub.add_parser("set-current", help="Define uma versão como modelo atual")
    set_current.add_argument("--models-dir", default=DEFAULT_MODELS_DIR)
    set_current.add_argument("--family", required=True, choices=sorted(MODEL_FAMILIES))
    set_current.add_argument("--version", required=True)
    set_current.set_defaults(func=command_set_current)

    predict = sub.add_parser("predict-text", help="Classifica um texto usando o modelo atual")
    predict.add_argument("--models-dir", default=DEFAULT_MODELS_DIR)
    predict.add_argument("--family", required=True, choices=sorted(MODEL_FAMILIES))
    predict.add_argument("--version", default=None, help="Se vazio, usa current.json")
    predict.add_argument("--text", required=True)
    predict.add_argument("--max-length", type=int, default=256)
    predict.add_argument("--stride", type=int, default=64)
    predict.set_defaults(func=command_predict_text)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()