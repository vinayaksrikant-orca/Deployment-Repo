import requests
import pandas as pd

# Fetches the list of container images from the API WITH CORRECT PAGINATION
def get_list_container_images(base_url, container_image_endpoint, search_filter, api_key):
    headers = {
        'Authorization': f'Token {api_key}',
        'Content-Type': 'application/json'
    }
    
    all_images = []
    seen_ids = set() # Keeps track of IDs to prevent infinite looping
    limit = 100
    start_at_index = 0 # Orca typically uses start_at_index instead of offset
    
    # Determine if we need a '?' or '&' to append our pagination parameters
    separator = "&" if "?" in search_filter else "?"
    
    print("Fetching container images. This may take a moment...")
    
    while True:
        # Construct the URL with pagination parameters
        paginated_filter = f"{search_filter}{separator}limit={limit}&start_at_index={start_at_index}"
        url = f'{base_url}{container_image_endpoint}{paginated_filter}'
        
        response = requests.get(url, headers=headers)
        
        if response.status_code == 200:
            json_response = response.json()
            batch = json_response.get('data', [])
            
            if not batch:
                break # Exit loop if no data is returned
                
            # --- INFINITE LOOP FAILSAFE ---
            # Check if the API is handing us data we've already processed
            first_id = batch[0].get('id')
            if first_id in seen_ids:
                print("Note: Reached the end of unique API data (API started repeating). Breaking loop.")
                break
                
            # Add these new IDs to our memory
            for item in batch:
                seen_ids.add(item.get('id'))
            # ------------------------------
                
            all_images.extend(batch)
            print(f"Retrieved {len(all_images)} images so far...")
            
            # If the API returned fewer items than our limit, we've hit the last page
            if len(batch) < limit:
                break
                
            # Increase the index to fetch the next batch
            start_at_index += limit
            
            # Additional safety: Hard cap at 10,000 images to prevent runaway scripts
            if start_at_index >= 10000:
                print("Hard cap of 10,000 images reached. Stopping pagination.")
                break
                
        else:
            raise Exception(f"Error fetching data: {response.status_code} - {response.text}")
            
    # Return the aggregated list in the same dictionary structure the rest of the code expects
    return {'data': all_images}

# Fetches vulnerabilities for a specific container image from the API
def get_vulns_from_container_images(base_url, api_key):
    headers = {
        'Authorization': f'Token {api_key}',
        'Content-Type': 'application/json'
    }
    response = requests.get(base_url, headers=headers)
    
    if response.status_code == 200:
        return response.json()
    else:
        raise Exception(f"Error fetching data: {response.status_code} - {response.text}")

# Creates a detailed CSV report of vulnerabilities for all container images
def create_report(data):
    vulnerability_records = []
    
    for scan in data:
        image_name = scan.get("image_name")
        os_name = scan.get("image_os")
        os_version = scan.get("image_os_version")
        scan_time = scan.get("scan_time")
        
        # Iterate through all vulnerability groups and vulnerabilities
        for vuln_group in scan.get("vulnerabilities", []):
            for vuln in vuln_group.get("vulnerabilities", []):
                record = {
                    "Image": image_name,
                    "OS": os_name,
                    "OS Version": os_version,
                    "Scan Time": scan_time,
                    "Package": vuln.get("pkg_name"),
                    "Installed Version": vuln.get("installed_version"),
                    "Vulnerability ID": vuln.get("vulnerability_id"),
                    "Severity": vuln.get("severity"),
                    "Attack Vector": vuln.get("attack_vector"),
                    "Description": (vuln.get("description") or "").replace("\n", " ").replace("\r", " ").strip(),
                    "CVSS v2 Vector": vuln.get("cvss", {}).get("nvd", {}).get("v2_vector"),
                    "CVSS v2 Score": vuln.get("cvss", {}).get("nvd", {}).get("v2_score"),
                    "CVSS v3 Vector": vuln.get("cvss", {}).get("nvd", {}).get("v3_vector"),
                    "CVSS v3 Score": vuln.get("cvss", {}).get("nvd", {}).get("v3_score"),
                    "Source Link": vuln.get("source_link"),
                    "Published Date": vuln.get("published_date"),
                    "Last Modified Date": vuln.get("last_modified_date"),
                }
                vulnerability_records.append(record)
                
    # Convert the records to a DataFrame and save as CSV
    vuln_df = pd.DataFrame(vulnerability_records)
    vuln_df.to_csv("vulnerability_report.csv", index=False)
    print("Report saved as vulnerability_report.csv")

# Creates a summary CSV report of vulnerabilities by severity for each image
def create_short_report(data):
    summary_records = []

    for scan in data:
        image_name = scan.get("image_name")
        os_name = scan.get("image_os")
        os_version = scan.get("image_os_version")
        scan_time = scan.get("scan_time")
        sev = scan.get("vulnerabilities_by_severity", {})
        
        summary_records.append({
            "Image": image_name,
            "OS": os_name,
            "OS Version": os_version,
            "Scan Time": scan_time,
            "Critical": sev.get("CRITICAL", 0),
            "High": sev.get("HIGH", 0),
            "Medium": sev.get("MEDIUM", 0),
            "Low": sev.get("LOW", 0),
            "Unknown": sev.get("UNKNOWN", 0)
        })
        
    # Convert the summary records to a DataFrame and save as CSV
    summary_df = pd.DataFrame(summary_records)
    summary_df.to_csv("vulnerability_summary_by_image.csv", index=False)
    print("Report saved as vulnerability_summary_by_image.csv")

# Main function to orchestrate fetching data and generating reports
def main():
    api_key = "aHR0cHM6Ly9hcHAudXMub3JjYXNlY3VyaXR5LmlvfHxnaXNySGt5UWxqaVhqT2l1WDlzZjhHMkdmdjcxT0JZNg==" # API key should be set here
    base_url = "https://api.orcasecurity.io/api"
    container_image_endpoint = "/shiftleft/scan_logs/container_image/"
    
    # Empty string means fetch EVERYTHING
    search_filter = "" 
    aggregated_data = []
    
    try:
        # Get the list of container images (now handles pagination automatically)
        list_container_images = get_list_container_images(base_url, container_image_endpoint, search_filter, api_key)
        
        total_images = len(list_container_images.get('data', []))
        print(f"\nSuccessfully fetched all {total_images} container images. Now extracting vulnerabilities...\n")
        
        for index, container_image in enumerate(list_container_images.get('data', [])):
            id = container_image['id']
            # Get vulnerabilities for each container image
            container_images_vulns = get_vulns_from_container_images(f'{base_url}{container_image_endpoint}{id}/vulnerabilities/', api_key)
            
            container_image['vulnerabilities'] = container_images_vulns.get('data', [])
            aggregated_data.append(container_image)
            
            # Print a progress update every 10 images
            if (index + 1) % 10 == 0 or (index + 1) == total_images:
                print(f"Processed vulnerabilities for {index + 1}/{total_images} images...")
            
        # Generate detailed and summary reports
        print("\nGenerating final CSV reports...")
        create_report(aggregated_data)
        create_short_report(aggregated_data)
        print("\nAll tasks completed successfully!")
        
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    main()