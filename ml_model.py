import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os

def load_and_clean_data(base_path):
    print("📂 STEP 1 & 2: Loading and cleaning datasets...")
    files = [
        "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        "Wednesday-workingHours.pcap_ISCX.csv",
        "Tuesday-WorkingHours.pcap_ISCX.csv",
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"
    ]
    
    dataframes = []
    for file in files:
        full_path = os.path.join(base_path, file)
        if not os.path.exists(full_path):
            print(f"  ⚠️ Warning: {file} not found. Skipping.")
            continue
            
        print(f"  Loading {file}...")
        try:
            df = pd.read_csv(full_path, low_memory=False)
            
            # Clean
            df.columns = df.columns.str.strip()
            df = df.replace([np.inf, -np.inf], 0)
            df = df.dropna()
            
            # Ensure numeric only (excluding Label)
            for col in df.columns:
                if col != 'Label':
                    df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
                    
            dataframes.append(df)
        except Exception as e:
            print(f"  ❌ Error loading {file}: {e}")
            
    if not dataframes:
        raise ValueError("No datasets loaded. Please check the dataset directory path.")
        
    print("\n🔁 STEP 3: Merging datasets...")
    combined_df = pd.concat(dataframes, ignore_index=True)
    print(f"  Combined dataset shape: {combined_df.shape}")
    return combined_df

def balance_and_sample(df):
    print("\n🏷️ STEP 4: Label Encoding...")
    if 'Label' not in df.columns:
        raise ValueError("'Label' column missing from merged dataset.")
        
    df['Label'] = df['Label'].apply(lambda x: 0 if x == 'BENIGN' else 1)
    
    print("\n⚖️ STEP 5: Balancing dataset...")
    attack_df = df[df['Label'] == 1]
    normal_df = df[df['Label'] == 0]
    
    attack_count = len(attack_df)
    print(f"  Total Attack Traffic: {attack_count}")
    print(f"  Total Normal Traffic: {len(normal_df)}")
    
    if attack_count == 0:
        raise ValueError("No attack traffic found in datasets!")
        
    # Downsample normal to perfectly match attack count
    normal_downsampled = normal_df.sample(n=min(len(normal_df), attack_count), random_state=42)
    balanced_df = pd.concat([attack_df, normal_downsampled])
    
    print("\n⚡ STEP 6: Sampling (Performance Optimization)...")
    sample_size = min(30000, len(balanced_df))
    final_df = balanced_df.sample(n=sample_size, random_state=42)
    
    print(f"  Final sampled shape: {final_df.shape}")
    print(f"  Final Label distribution:\n{final_df['Label'].value_counts()}")
    
    return final_df

def train_and_select_features(df):
    print("\n✂️ STEP 7: Feature Separation...")
    X = df.drop(columns=['Label'])
    y = df['Label']
    
    print("\n🔥 STEP 8: Training Initial Model...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # Train initial fast model to figure out what features actually matter
    initial_model = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
    initial_model.fit(X_train, y_train)
    
    print("\n⭐ STEP 10: Feature Selection...")
    importances = initial_model.feature_importances_
    feature_names = X.columns
    
    # Sort and get top 20
    indices = np.argsort(importances)[::-1]
    top_n = 20
    top_features = [feature_names[i] for i in indices[:top_n]]
    
    print(f"  Top {top_n} most important features selected:")
    for i, feature in enumerate(top_features):
        print(f"    {i+1}. {feature} (Importance: {importances[indices[i]]:.4f})")
        
    print("\n🔄 Retraining final optimized model with ONLY top features...")
    X_top = X[top_features]
    X_train_top, X_test_top, y_train_top, y_test_top = train_test_split(X_top, y, test_size=0.2, random_state=42)
    
    final_model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    final_model.fit(X_train_top, y_train_top)
    
    print("\n📊 STEP 9: Final Model Evaluation...")
    y_pred_top = final_model.predict(X_test_top)
    print(f"  Accuracy: {accuracy_score(y_test_top, y_pred_top) * 100:.2f}%")
    print("\n  Classification Report:")
    print(classification_report(y_test_top, y_pred_top, target_names=["Normal", "Attack"]))
    
    return final_model, top_features

def main():
    base_path = r"O:\EdgMon_V4.0\MachineLearningCVE"
    
    try:
        combined_df = load_and_clean_data(base_path)
        final_df = balance_and_sample(combined_df)
        model, top_features = train_and_select_features(final_df)
        
        print("\n💾 STEP 11: Saving Artifacts...")
        joblib.dump(model, 'model.pkl')
        joblib.dump(top_features, 'model_features.pkl')
        print("  ✅ Saved optimized 'model.pkl' and 'model_features.pkl' successfully.")
        
        print("\n🎉 Training pipeline completed successfully!")
        
    except Exception as e:
        print(f"\n❌ Pipeline failed: {e}")

# 🔗 STEP 12: Prepare for Flask Integration
def predict_attack(input_features, model_path='model.pkl', features_path='model_features.pkl'):
    """
    Helper function for real-time predictions.
    Accepts a dictionary of features and correctly maps them to the model's expected 20 features.
    """
    try:
        model = joblib.load(model_path)
        feature_names = joblib.load(features_path)
        
        # If passed a dictionary, map it to the exact 20 features the model expects
        if isinstance(input_features, dict):
            # Fill missing features with 0
            ordered_array = [input_features.get(feature, 0) for feature in feature_names]
            # Convert to DataFrame to avoid scikit-learn warnings about missing feature names
            ordered_df = pd.DataFrame([ordered_array], columns=feature_names)
            return model.predict(ordered_df)[0]
        else:
            return model.predict([input_features])[0]
            
    except Exception as e:
        print(f"Prediction error: {e}")
        return 0

if __name__ == "__main__":
    main()
