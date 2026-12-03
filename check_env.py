import torch
import pytorch_tabnet
import importlib.metadata

print("==================================================")
print(" AUDIT DE L'ENVIRONNEMENT DE TRAVAIL (MLOps) ")
print("==================================================")

print("\n[+] Audit PyTorch")
print(f"    - Version : {torch.__version__}")
print(f"    - Chemin d'installation : {torch.__file__}")

print("\n[+] Audit TabNet")
try:
    tabnet_version = importlib.metadata.version('pytorch-tabnet')
except importlib.metadata.PackageNotFoundError:
    tabnet_version = "Inconnue"
print(f"    - Version : {tabnet_version}")
print(f"    - Chemin d'installation : {pytorch_tabnet.__file__}")

print("\n[+] Audit Matériel (GPU)")
cuda_available = torch.cuda.is_available()
print(f"    - CUDA Disponible (GPU prêt) : {cuda_available}")
if cuda_available:
    print(f"    - Nom du GPU détecté : {torch.cuda.get_device_name(0)}")
else:
    print("    - Attention : CUDA n'est pas détecté. L'entraînement s'est fait sur CPU.")

print("\n==================================================")
