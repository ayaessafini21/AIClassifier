from django.shortcuts import render, redirect
from django.views import View
from django.contrib import messages
from base.forms import DbConnectionForm
from .models import DbConnection, Table, SensitiveInfo
import pymysql
import re
import datetime 
import spacy
import joblib 
from django.http import HttpRequest, JsonResponse
from sentence_transformers import SentenceTransformer
import logging
from django.utils import timezone

model_path = 'D:\\StageCybrForge\\PII Synthetic Data\\newmodels\\logisticregression.pkl'
embedd_model = SentenceTransformer("all-MiniLM-L6-v2")

LABEL_DESCRIPTIONS = {
    'Ethnical': 'This contains information about ethnic background or race of individuals.',
    'Genetical': 'This is giving information about genetics of individuals.',
    'Medicine/Health': 'This contains sensitive medical or health-related information.',
    'Philosophic conviction': 'This reveals philosophical or ideological beliefs of individuals.',
    'Politics': 'This contains information about political affiliations or opinions.',
    'Religion': 'This reveals religious beliefs or affiliations of individuals.',
    'Syndical': 'This contains information about trade union membership or activities.',
    'groupe sanguin': 'This contains blood type information, which is sensitive health data.',
    'parti_politique': 'This contains information about political party affiliation.',
    'religion': 'This reveals religious beliefs or affiliations.',
    'syndicats': 'This contains information about trade union membership.',
}
logger = logging.getLogger(__name__)

class Homeview(View):
    def get(self, request):
        if not request.user.is_authenticated:
            return render(request, 'home.html')
        else:
            form = DbConnectionForm()
            return render(request,'mainpage.html',{"form":form})

class MainView(View):
    def get(self, request):
        form = DbConnectionForm()
        return render(request, 'mainpage.html', {"form": form})
    
    def post(self, request):
        form = DbConnectionForm(request.POST)
        if form.is_valid():
            data = form.cleaned_data
            try:
                dbtype = data['db_type']
                host = data['host']
                port = data['port']
                db_name = data['db_name']
                username = data['username']
                password = data['password']
                table_name = data['table_name']

                if dbtype == 'MySQL':
                    try: 
                        connection = pymysql.connect(
                            host=host,
                            user=username,
                            password=password,
                            database=db_name,
                            port=port
                        )
                        with connection:
                            print("Connection successful")
                            
                            # Create or get database connection record
                            db_connection, created = DbConnection.objects.get_or_create(
                                host=host,
                                port=port,
                                name=db_name,
                                organization=request.user.organizations.first(),
                                defaults={
                                    'db_type': dbtype.lower(),
                                    'username': username,
                                    'user_connected': request.user,
                                    'is_active': True
                                }
                            )
                            
                            table_obj, table_created = Table.objects.get_or_create(
                                name=table_name,
                                database=db_connection
                            )
                            
                            if table_created:
                                print(f"Created new table record: {table_name}")
                            
                            # Start PII scanning
                            found_sensitive = iterate_over_table(connection, db_name, table_name, table_obj)
                            
                            request.session['current_table_id'] = table_obj.id
                            
                            # Only redirect if sensitive data was found
                            if found_sensitive:  # This will be True if sensitive data was found
                                return redirect('results')
                            else:
                                messages.info(request, f"Scan completed. No sensitive data found in table '{table_name}'.")
                                return render(request, 'mainpage.html', {"form": form})
                            
                    except pymysql.Error as e:
                        messages.error(request, f"MySQL error: {e}")
                        logger.error(f"MySQL connection error: {e}")

            except Exception as e:
                messages.error(request, f"Error: {e}")
                logger.error(f"General error in MainView: {e}")
        else:
            messages.error(request, "Form is not valid.")

        return render(request, 'mainpage.html', {"form": form})
    
class ResultView(View):
    def get(self, request):
        table_id = request.session.get('current_table_id')
        
        if not table_id:
            messages.error(request, "No active scan found. Please start a new scan.")
            return redirect('main')  # Redirect back to main page
        
        try:
            table_obj = Table.objects.get(id=table_id)
            
            # Get all sensitive data for this table, ordered by most recent first
            sensitive_data = SensitiveInfo.objects.filter(
                table=table_obj
            ).order_by('-detected_at')  # Most recent first
            
            # Get sample data from the original table if needed
            sample_data = None
            try:
                # You might want to store connection details in session or recreate connection
                # For now, this is a placeholder - you'd need to implement based on your needs
                sample_data = self.get_sample_data(table_obj)
            except:
                sample_data = None
            
            context = {
                'table': table_obj,
                'sensitive_data': sensitive_data,
                'sensitive_count': sensitive_data.count(),
                'label_descriptions': LABEL_DESCRIPTIONS,  
            }
            return render(request, 'resultpage.html', context)
            
        except Table.DoesNotExist:
            messages.error(request, "Table not found.")
            return redirect('main')
    
    def get_sample_data(self, table_obj):
        """
        Get sample data from the original table - placeholder for now
        """
        return None
    
def iterate_over_table(connection, db, table_name, table_obj, batch_size=500):
    # Get text columns
    column_query = """
        SELECT COLUMN_NAME, DATA_TYPE
        FROM INFORMATION_SCHEMA.COLUMNS
        WHERE TABLE_NAME = %s AND TABLE_SCHEMA = %s
    """
    
    with connection.cursor() as cursor:
        cursor.execute(column_query, (table_name, db))
        results = cursor.fetchall()
        
        text_columns = [
            col_name for col_name, data_type in results
            if data_type.upper() in ['CHAR','VARCHAR','BINARY','VARBINARY','TINYTEXT','TEXT','MEDIUMTEXT','LONGTEXT']
        ]
        
        if not text_columns:
            print(f"No text columns found in table {table_name}")
            return False
        
        print(f"Found text columns: {text_columns}")
        
        # Get primary key or use row number for identification
        try:
            pk_query = """
                SELECT COLUMN_NAME
                FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE
                WHERE TABLE_NAME = %s AND TABLE_SCHEMA = %s AND CONSTRAINT_NAME = 'PRIMARY'
            """
            cursor.execute(pk_query, (table_name, db))
            pk_result = cursor.fetchone()
            primary_key = pk_result[0] if pk_result else None
        except:
            primary_key = None
        
        # Build select query with row identification
        columns_str = ", ".join([f"`{col}`" for col in text_columns])
        if primary_key:
            select_query = f"SELECT `{primary_key}`, {columns_str} FROM `{table_name}`"
        else:
            select_query = f"SELECT ROW_NUMBER() OVER() as row_id, {columns_str} FROM `{table_name}`"
        
        cursor.execute(select_query)
        
        row_count = 0
        sensitive_count = 0
        found_sensitive = False
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            
            for row in rows:
                row_count += 1
                row_id = str(row[0])
                data_values = row[1:]
                
                # Check each text column in this row
                for col_idx, value in enumerate(data_values):
                    if value is None or str(value).strip() == '':
                        continue
                        
                    column_name = text_columns[col_idx]
                    cell_value = str(value).strip()
                    
                    # Apply the detection functions - get all sensitive results
                    dict_result = check_cell_sensitivity(cell_value, model_path, embedd_model)
                    if dict_result['found']:
                        # Check if we already have a record for this specific cell
                        existing_record = SensitiveInfo.objects.filter(
                            table=table_obj,
                            row_id=row_id,
                            column_name=column_name,
                            original_text=cell_value
                        ).first()
                        
                        if not existing_record:
                            try:
                                timenow = timezone.now()
                                sensitive_info = SensitiveInfo.objects.create(
                                    table=table_obj,
                                    row_id=row_id,
                                    column_name=column_name,
                                    label=dict_result['label'],
                                    original_text=cell_value,
                                    detected_at=timenow
                                )
                                sensitive_count += 1
                                found_sensitive = True
                                print(f"Sensitive data found: Row {row_id}, Column {column_name}, Label: {dict_result['label']}")
                            
                            except Exception as e:
                                logger.error(f"Error saving sensitive data: {e}")
                        else:
                            found_sensitive = True
                    
            print(f"Processed {row_count} rows, found {sensitive_count} sensitive items so far...")
    
    print(f"Scan complete. No sensitive data found.")
    return found_sensitive

def check_cell_sensitivity(cell_value,model_path,embedd_model):
    if not cell_value or len(cell_value.strip()) < 2:
        return {'found': False, 'label': None}  
    
    # Step 1: Check regex patterns
    regex_result = check_regex(cell_value)
    
    if regex_result["found"] is True:
        return {'found': True, 'label': regex_result["key"]}
    elif regex_result["found"] is False:
        return {'found': False, 'label': None}  
    else:
        # Step 2: Check with ML classifier for sensitive content domains
        ml_result = classify_content(cell_value, model_path, embedd_model)
        if ml_result["found"]:
            return {'found': True, 'label': ml_result["key"]}
    
    return {'found': False, 'label': None}  

def check_regex(cell):
    """Check for specific patterns that are NOT considered sensitive"""
    # All the regex patterns from your original code
    email_regex = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    phone_number_regex = r'\+212[67][0-9]{8}'
    cin_regex = r'[A-Z]{1}[0-9]{6}'
    rib_regex = r'\b\d{3}\s?\d{3}\s?\d{13}\s?\d{2}\b'
    compte_bancaire_regex = r'\b\d{13}\b'
    carte_bancaire_regex = r'\b(?:\d{4}[ -]?){3}\d{4}\b'
    montant_regex = r'[1-9][0-9]{2,}'
    ip_address_regex = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    mac_address_regex = r'\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b'
    
    date_formats = [
        "%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d", "%Y-%m-%d", "%d.%m.%Y",
        "%d %b %Y", "%d %B %Y", "%b %d, %Y", "%B %d, %Y"
    ]
    date_expo_regex = r'\d{2}/\d{2}'
    
    parti_politique_list = [x.lower() for x in [
        "Parti de la Justice et du Développement", "PJD",
        "Parti Authenticité et Modernité", "PAM",
        "Parti de l'Istiqlal", "PI",
        "Rassemblement National des Indépendants", "RNI",
        "Union Socialiste des Forces Populaires", "USFP",
        "Union Constitutionnelle", "UC",
        "Mouvement Populaire", "MP",
        "Parti du Progrès et du Socialisme", "PPS",
        "Parti Socialiste Unifié", "PSU",
        "Front des Forces Démocratiques", "FFD",
        "Parti de la Gauche Verte", "PGV",
        "Parti Al Ahd Addimocrati", "PAA",
        "Parti de l'Environnement et du Développement Durable", "PEDD",
        "Parti Démocrate Amazigh Marocain", "PDAM"
    ]]
    groupe_sanguin_list = [
        "A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"
    ]
    religion = [x.lower() for x in [
        "islam", "musulman", "musulmane", "coran", "hadith", "imam", "mosquée",
        "christianisme", "chrétien", "chrétienne", "église", "bible", "prêtre", "pape",
        "catholique", "protestant", "orthodoxe",
        "judaïsme", "juif", "juive", "synagogue", "torah", "rabbin",
        "bouddhisme", "bouddha", "temple", "lama",
        "hindouisme", "hindou", "hindoue", "vedic", "karma",
        "athée", "agnostique", "spiritualité", "croyance", "religion"
    ]]
    syndicats_maroc = [x.lower() for x in [
        "UMT", "Union Marocaine du Travail",
        "UGTM", "Union Générale des Travailleurs du Maroc",
        "CDT", "Confédération Démocratique du Travail",
        "FDT", "Fédération Démocratique du Travail",
        "UNTM", "Union Nationale du Travail au Maroc",
        "ODT", "Organisation Démocratique du Travail",
        "Syndicat National de l'Enseignement",
        "Syndicat National de la Santé",
        "Syndicat National des Transports",
        "Syndicat des Banques",
        "Syndicat National de l'Énergie",
        "Syndicat Libre de la Fonction Publique"
    ]]
    keywords = {
    "Politics": parti_politique_list,      
    "Religion": religion,                  
    "Syndical": syndicats_maroc,         
    }
    patterns = {
        "email": email_regex,
        "phone": phone_number_regex,
        "cin": cin_regex,
        "rib": rib_regex,
        "compte_bancaire": compte_bancaire_regex,
        "carte_bancaire": carte_bancaire_regex,
        "montant": montant_regex,
        "ip": ip_address_regex,
        "mac": mac_address_regex,
        "dateexpo": date_expo_regex
    }
    
    cell_str = str(cell).strip()
    
    # Check regex patterns
    for key, regex in patterns.items():
        if re.search(regex, cell_str):
            return {"found": False, "key": key, "cell": cell_str}
    
    # Check date formats 
    for fmt in date_formats:
        try:
            datetime.datetime.strptime(cell_str, fmt)
            return {"found": False, "key": "date", "cell": cell_str}
        except ValueError:
            continue
    
    if cell_str.upper() in groupe_sanguin_list:
        return {"found": True, "key": "Genetical", "cell": cell_str}

    # Check keywords
    special_char_regex = r"[^a-zA-Z0-9'\s]"
    clean_cell = cell_str.replace("â€™", "'")
    clean_cell = re.sub(special_char_regex, '', clean_cell).lower()
    
    for key, lst in keywords.items():
        for keyword in lst:
            if keyword.lower() in clean_cell:
                return {"found": True, "key": key, "cell": cell_str}
    
    return {"found": None, "key": None, "cell": cell_str} #we do this so if no regex was found , then its a text and we apply on it the model

def check_locations_and_names(cell):
    """Check for person names and locations using spaCy NER"""
    try:
        # Load the spaCy model (consider caching this globally for better performance)
        spacy_model = spacy.load('D:\\StageCybrForge\\PII Synthetic Data\\output\\model-last')
        doc = spacy_model(str(cell))
        
        for ent in doc.ents:
            if ent.label_ == 'PER' or ent.label_ == 'LOC':
                return {"found": True, "key": ent.label_, "cell": str(cell)}
                
    except Exception as e:
        logger.error(f"Error in spaCy NER: {e}")
        
    return {"found": False, "key": None, "cell": str(cell)}

def classify_content(cell,model_path,embedd_model):
    """Classify content using ML model to detect sensitive domains"""
    try:
        ml_model = joblib.load(model_path)
        
        label_mapping = {0: 'Education',
                        1: 'Ethnical', 
                        2: 'Genetical',
                        3: 'Location',
                        4: 'Medicine/Health', 
                        5: 'Name',
                        6: 'Philosophic conviction', 
                        7: 'Politics', 
                        8: 'Religion', 
                        9: 'Syndical', 
                        10: 'Work'}
   
        embedding = embedd_model.encode(str(cell))
        result = ml_model.predict([embedding])
        
        predicted_label = result[0]
        category = label_mapping.get(predicted_label, 'Unknown')
        
        # Education (0) and Work (8) are NOT sensitive
        if predicted_label == 0 or predicted_label == 3 or predicted_label == 5 or predicted_label == 8 :
            return {"found": False, "key": category, "cell": str(cell)}
        else:
            return {"found": True, "key": category, "cell": str(cell)}
            
    except Exception as e:
        logger.error(f"Error in ML classification: {e}")
        return {"found": False, "key": "error", "cell": str(cell)}