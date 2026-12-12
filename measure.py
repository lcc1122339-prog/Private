'''
:Date:            4/2023
'''
import re, random
from charm.toolbox.pairinggroup import PairingGroup, G1, G2, GT
from charm.toolbox.secretutil import SecretUtil
from charm.toolbox.policytree import PolicyParser
from secretutil import SecretUtil

from fabeo22kp import FABEO22KP
from FEASE_PAEKS import PAEKS_DL
from sa import SA
from saus import SAUS
from safs import SAFS
import time,statistics


def run(paeks, kw_list, kw_policy):
    pp = paeks.setup()
    (pk_r, sk_r) = paeks.keygen_r(pp)
    (pk_s, sk_s) = paeks.keygen_s(pp)
    trapdoor = paeks.trapdoor(pp, pk_s, sk_r, kw_policy)
    ct = paeks.encrypt(pk_r, sk_s, kw_list)
    subsets, result = paeks.search(ct, trapdoor)

    if debug:
        if result == 1:
            print("Successful search for {}!".format(paeks.name))
        else:
            print("Search failed for {}!".format(paeks.name))
    return subsets

def run_sa(paeks, kw_list, kw_policy):
    pp = paeks.setup()
    (pk_r, sk_r) = paeks.setup_r(pp)
    (pk_s, sk_s) = paeks.setup_s(pp)
    td = paeks.trapdoor(pp, pk_s, sk_r, kw_policy)
    ct = paeks.encrypt(pp, pk_r, sk_s, kw_list)
    subsets,result = paeks.search(ct, td)

    if debug:
        if result == 1:
            print("Successful search for {}!".format(paeks.name))
        else:
            print("Search failed for {}!".format(paeks.name))
    return subsets

def run_saus(paeks, kw_list, kw_policy, num_senders):
    pp = paeks.setup()
    pk_s_array, sk_s_array = paeks.setup_s(pp, num_senders)
    pk_r, sk_r = paeks.setup_r(pp)
    td = paeks.trapdoor(pp, pk_s_array, sk_r, kw_policy)

    
    sender_index = 0
    ct = paeks.encrypt(pp, pk_r, sk_s_array, kw_list, sender_index)
    subsets,result = paeks.search(ct, td)

    if debug:
        if result == 1:
            print("Successful search for {}!".format(paeks.name))
        else:
            print("Search failed for {}!".format(paeks.name))
        print(f"Number of senders: {num_senders}")
    return subsets

def run_safs(paeks, kw_list, kw_policy, num_senders):
    pp = paeks.setup()
    pk_s_array, sk_s_array = paeks.setup_s(pp, num_senders)
    pk_r, sk_r = paeks.setup_r(pp, pk_s_array)
    td = paeks.trapdoor(pp, pk_s_array, sk_r, kw_policy)

    
    sender_index = 0
    ct = paeks.encrypt(pp, pk_r, sk_s_array, kw_list, sender_index)
    subsets,result = paeks.search(ct, td)

    if debug:
        if result == 1:
            print("Successful search for {}!".format(paeks.name))
        else:
            print("Search failed for {}!".format(paeks.name))
        print(f"Number of senders: {num_senders}")
    return subsets


def run_kpabe(kp_abe, attr_list, attr_policy, msg):
    (pk, msk) = kp_abe.setup()
    key = kp_abe.keygen(pk, msk, attr_policy)
    ct = kp_abe.encrypt(pk, msg, attr_list)
    subsets, result = kp_abe.decrypt(pk, ct, key, msg)

    if debug:
        if result == 1:
            print("Successful decryption for {}!".format(kp_abe.name))
        else:
            print("Decryption failed for {}!".format(kp_abe.name))
    return subsets

def wordList_prep(num_words):
    f = open('./words.txt', 'r')
    lines = f.readlines()

    word_list = []
    i = 0
    indices = random.sample(range(1, 466466), num_words)
    for i in indices:
        word = lines[i]
        word = word.split('\n')[0]
        word = word.replace("'", "")
        word = word.replace("-", "")
        word_list.append(word.upper())
    f.close()
    return word_list


def create_list_and_policy(n_1, n_2):
    word_list = wordList_prep(n_1)

    kw_list, attr_list = [], []
    for i in word_list:
        kw = i
        attr = i
        kw = kw + ':' + str(random.choice(range(1, 10)))
        kw_list.append(kw)
        attr_list.append(attr)

    choice = [' and ', ' or ']
    indices = random.sample(range(len(word_list)), n_2)

    kw_policy, attr_policy = '', ''
    for i, num in enumerate(indices):
        policy_name = word_list[num]
        k = random.choice(choice)

        if i in range(len(indices) - 1):
            kw_policy = kw_policy + policy_name + ':' + str(random.choice(range(1, 10))) + '' + k + ''
            attr_policy = attr_policy + policy_name + k + ''
        else:
            kw_policy = kw_policy + policy_name + ':' + str(random.choice(range(1, 10)))
            attr_policy = attr_policy + policy_name

    
    
    
    
    return kw_list, kw_policy, attr_list, attr_policy

def run_experiment(scheme, kw_list, kw_policy, num_senders=None):
    start_time = time.time()
    if scheme.name in ['SAUS', 'SAFS']:
        result = globals()[f"run_{scheme.name.lower()}"](scheme, kw_list, kw_policy, num_senders)
    else:
        result = globals()[f"run_{scheme.name.lower()}"](scheme, kw_list, kw_policy)
    end_time = time.time()
    return end_time - start_time

def measure_encrypt(scheme, kw_list, pk_r, sk_s, pp, sender_index=None, iterations=100):
    runtimes = []
    for _ in range(iterations):
        start_time = time.time()
        if scheme.name == 'PAEKS_DL':
            ct = scheme.encrypt(pk_r, sk_s, kw_list)
        elif scheme.name == 'SA':
            ct = scheme.encrypt(pp, pk_r, sk_s, kw_list)
        else:  
            ct = scheme.encrypt(pp, pk_r, sk_s, kw_list, sender_index)
        end_time = time.time()
        runtimes.append(end_time - start_time)
    return statistics.mean(runtimes)

def measure_trapdoor(scheme, kw_policy, pp, pk_s, sk_r, iterations=100):
    runtimes = []
    for _ in range(iterations):
        start_time = time.time()
        td = scheme.trapdoor(pp, pk_s, sk_r, kw_policy)
        end_time = time.time()
        runtimes.append(end_time - start_time)
    return statistics.mean(runtimes)

def generate_growing_policy_or(start, count): 
    policy = []
    for i in range(count):
        policy.append(f"{1001+i}:{1+i}")
    return " or ".join(policy)

def generate_growing_policy_and(start, count): 
    policy = []
    for i in range(count):
        policy.append(f"{1001+i}:{1+i}")
    return " and ".join(policy)

def generate_kw_list(count):
    return [f"{1001+i}:{1+i}" for i in range(count)]

def measure_search(scheme, ct, td, iterations=100):
    runtimes = []
    for _ in range(iterations):
        start_time = time.time()
        result = scheme.search(ct, td)
        end_time = time.time()
        runtimes.append(end_time - start_time)
    return statistics.mean(runtimes)

def initialize_scheme(scheme, pp, num_senders=None):
    scheme_name = scheme.name.upper()
    if 'PAEKS' in scheme_name and 'DL' in scheme_name:
        pk_r, sk_r = scheme.keygen_r(pp)
        pk_s, sk_s = scheme.keygen_s(pp)
        return pk_r, sk_r, pk_s, sk_s, None, None
    elif scheme_name == 'SA':
        pk_r, sk_r = scheme.setup_r(pp)
        pk_s, sk_s = scheme.setup_s(pp)
        return pk_r, sk_r, pk_s, sk_s, None, None
    elif scheme_name in ['SAUS', 'SAFS']:
        pk_s_array, sk_s_array = scheme.setup_s(pp, num_senders)
        pk_r, sk_r = scheme.setup_r(pp) if scheme_name == 'SAUS' else scheme.setup_r(pp, pk_s_array)
        return pk_r, sk_r, None, None, pk_s_array, sk_s_array
    else:
        raise ValueError(f"Unknown scheme: {scheme_name}")

def encrypt(scheme, kw_list, pk_r, sk_s, pp, sender_index=None):
    if scheme.name.upper() == 'PAEKS_DL':
        return scheme.encrypt(pk_r, sk_s, kw_list)
    elif scheme.name.upper() == 'SA':
        return scheme.encrypt(pp, pk_r, sk_s, kw_list)
    else:  
        return scheme.encrypt(pp, pk_r, sk_s, kw_list, sender_index)

def trapdoor(scheme, kw_policy, pp, pk_s, sk_r):
    return scheme.trapdoor(pp, pk_s, sk_r, kw_policy)

def main():
    pairing_group = PairingGroup('MNT224')
    schemes = [PAEKS_DL(pairing_group), SA(pairing_group), SAUS(pairing_group), SAFS(pairing_group)]
    num_senders = 1

    with open('data.txt', 'w') as f:
        
        for kw_count in range(10, 101, 10):
            kw_list, _, _, _ = create_list_and_policy(kw_count, 10)  
            for scheme in schemes:
                pp = scheme.setup()
                pk_r, sk_r, pk_s, sk_s, pk_s_array, sk_s_array = initialize_scheme(scheme, pp, num_senders)

                if 'PAEKS' in scheme.name.upper() and 'DL' in scheme.name.upper() or scheme.name.upper() == 'SA':
                    runtime = measure_encrypt(scheme, kw_list, pk_r, sk_s, pp)
                else:  
                    runtime = measure_encrypt(scheme, kw_list, pk_r, sk_s_array, pp, sender_index=0)

                f.write(f"{scheme.name}-encrypt-{kw_count}: {runtime}\n")
                print(f"Completed: {scheme.name} encrypt with {kw_count} keywords")

        
        for policy_count in range(10, 51, 5):
            _, kw_policy, _, _ = create_list_and_policy(50, policy_count)
            for scheme in schemes:
                pp = scheme.setup()
                pk_r, sk_r, pk_s, sk_s, pk_s_array, sk_s_array = initialize_scheme(scheme, pp, num_senders)

                if 'PAEKS' in scheme.name.upper() and 'DL' in scheme.name.upper() or scheme.name.upper() == 'SA':
                    runtime = measure_trapdoor(scheme, kw_policy, pp, pk_s, sk_r)
                else:  
                    runtime = measure_trapdoor(scheme, kw_policy, pp, pk_s_array, sk_r)

                f.write(f"{scheme.name}-trapdoor-{policy_count}: {runtime}\n")
                print(f"Completed: {scheme.name} trapdoor with policy size {policy_count}")

        
        kw_list = generate_kw_list(10)
        for kw_count in range(1, 11):  
            kw_policy = generate_growing_policy_or(1001, kw_count)
            

            for scheme in schemes:
                pp = scheme.setup()
                pk_r, sk_r, pk_s, sk_s, pk_s_array, sk_s_array = initialize_scheme(scheme, pp, num_senders)

                ct = encrypt(scheme, kw_list, pk_r,
                             sk_s if scheme.name.upper() in ['PAEKS_DL', 'SA'] else sk_s_array,
                             pp,
                             sender_index=0 if scheme.name.upper() in ['SAUS', 'SAFS'] else None)

                td = trapdoor(scheme, kw_policy, pp,
                              pk_s if scheme.name.upper() in ['PAEKS_DL', 'SA'] else pk_s_array,
                              sk_r)

                runtime = measure_search(scheme, ct, td)

                f.write(f"{scheme.name}-search-{kw_count}: {runtime}\n")
                print(f"Completed: {scheme.name} search with {kw_count} keywords")

        kw_list = [f"{1001 + i}:{1 + i}" for i in range(50)]
        for kw_count in range(5, 51, 5):  
            kw_policy = generate_growing_policy_and(1001, kw_count)
            

            for scheme in schemes:
                pp = scheme.setup()
                pk_r, sk_r, pk_s, sk_s, pk_s_array, sk_s_array = initialize_scheme(scheme, pp, num_senders)

                ct = encrypt(scheme, kw_list, pk_r,
                             sk_s if scheme.name.upper() in ['PAEKS_DL', 'SA'] else sk_s_array,
                             pp,
                             sender_index=0 if scheme.name.upper() in ['SAUS', 'SAFS'] else None)

                td = trapdoor(scheme, kw_policy, pp,
                              pk_s if scheme.name.upper() in ['PAEKS_DL', 'SA'] else pk_s_array,
                              sk_r)

                runtime = measure_search(scheme, ct, td)

                f.write(f"{scheme.name}-search-{kw_count}: {runtime}\n")
                print(f"Completed: {scheme.name} search with {kw_count} keywords")

if __name__ == "__main__":
    debug = False
    main()