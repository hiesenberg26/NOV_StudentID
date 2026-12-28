import subprocess, sys
with open("run_output.txt", "w") as out:
    for s in ["urls.py", "product_query.py", "object_policy.py", "fetch_policy.py", "auth_model.py"]:
        r = subprocess.run([sys.executable, s], capture_output=True, text=True, check=True)
        out.write(f"== {s} ==\n{r.stdout}\n"); print(f"== {s} ==\n{r.stdout}")
