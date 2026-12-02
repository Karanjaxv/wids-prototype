import os
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix, ConfusionMatrixDisplay, classification_report

np.random.seed(42)
normal_rates = np.random.normal(loc=15, scale=10, size=700).clip(1, 60)
normal_types = [2] * 500 + [0] * 200
normal_subtypes = [0] * 500 + [8] * 150 + [12] * 50

attack_rates = np.random.normal(loc=180, scale=40, size=300).clip(80, 300)
attack_types = [0] * 300
attack_subtypes = [12] * 300

normal_rates[-20:] = np.random.uniform(150, 200, 20)
attack_rates[-20:] = np.random.uniform(5, 20, 20)

data = pd.DataFrame({
    'frame_type': normal_types + attack_types,
    'frame_subtype': normal_subtypes + attack_subtypes,
    'pkt_rate': np.concatenate([normal_rates, attack_rates]),
    'label': [0] * 700 + [1] * 300
})

X = data[['frame_type', 'frame_subtype', 'pkt_rate']]
y = data['label']
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

clf = DecisionTreeClassifier(max_depth=4, random_state=42)
clf.fit(X_train, y_train)
y_pred = clf.predict(X_test)
accuracy = accuracy_score(y_test, y_pred) * 100

os.makedirs("results", exist_ok=True)
report = classification_report(y_test, y_pred, target_names=["Normal", "Deauth Attack"])
cm = confusion_matrix(y_test, y_pred)

with open("results/metrics_report.txt", "w") as f:
    f.write(f"Model Accuracy: {accuracy:.2f}%\n\n")
    f.write("Classification Report:\n" + report + "\n")
    f.write("Confusion Matrix:\n" + str(cm) + "\n")

fig, ax = plt.subplots(figsize=(6, 5))
ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=["Normal", "Deauth Attack"]).plot(ax=ax, cmap="Blues", values_format="d")
ax.set_title(f"WIDS Decision Tree Confusion Matrix (Accuracy: {accuracy:.2f}%)")
plt.tight_layout()
fig.savefig("results/confusion_matrix.png", dpi=300)
print(report)
print("Confusion Matrix:\n", cm)
